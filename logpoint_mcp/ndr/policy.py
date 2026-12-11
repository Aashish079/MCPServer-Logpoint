"""Deterministic guardrails for NDR changes, checked in code before NDR sees them.

* Tuning rules are two-step (preview, then apply with the preview's confirm token), and only rules
  whose note starts with NDR_RULE_NOTE_PREFIX (rules this server created) can be changed or deleted.
* Rate limits per hour for rule changes and for raw-data (PCAP) extractions, which load the sensor.
* Every applied change is written to the audit log.
"""
from __future__ import annotations

import json
import logging
import time
from collections import deque
from typing import Any, Literal

from ..config import NDRSettings
from ..confirm import ConfirmTokens, PolicyError

audit_logger = logging.getLogger("logpoint_mcp.audit")

Kind = Literal["rule", "pcap"]


class NDRPolicy:
    def __init__(self, settings: NDRSettings, *, key: bytes | None = None) -> None:
        self._settings = settings
        self._tokens = ConfirmTokens(key=key)
        self._applied: dict[str, deque[float]] = {"rule": deque(), "pcap": deque()}

    @property
    def note_prefix(self) -> str:
        return self._settings.rule_note_prefix

    def check_managed(self, rule: dict[str, Any]) -> None:
        if not str(rule.get("note") or "").startswith(self.note_prefix):
            raise PolicyError(
                f"NDR tuning rule {rule.get('id')} was not created by this server (its note doesn't start with "
                f"{self.note_prefix!r}), so it can't be changed here. Ask an analyst to change it in NDR."
            )

    def issue_token(self, action: str, plan: Any) -> tuple[str, str]:
        return self._tokens.issue(action, plan, self._settings.confirm_ttl_seconds)

    def verify_token(self, token: str | None, action: str, plan: Any) -> None:
        self._tokens.verify(token, action, plan)

    def remaining(self, kind: Kind) -> int:
        applied = self._applied[kind]
        now = time.time()
        while applied and applied[0] < now - 3600:
            applied.popleft()
        return max(0, self._limit(kind) - len(applied))

    def check_rate(self, kind: Kind, changes: int) -> None:
        left = self.remaining(kind)
        if changes > left:
            name = "NDR_MAX_RULE_CHANGES_PER_HOUR" if kind == "rule" else "NDR_MAX_PCAP_PER_HOUR"
            raise PolicyError(
                f"Rate limit: at most {self._limit(kind)} NDR {kind} changes per hour ({name}); "
                f"{left} left this hour, {changes} requested. Try again later or do fewer."
            )

    def record(self, kind: Kind, action: str, **details: Any) -> None:
        """Count an applied change against its rate limit and audit it."""
        count = int(details.get("count", 1))
        self._applied[kind].extend([time.time()] * max(1, count))
        self.audit(action, **details)

    @staticmethod
    def audit(action: str, **details: Any) -> None:
        entry = {"action": action, **details}
        audit_logger.info("ndr change %s", json.dumps(entry, default=str, sort_keys=True))

    def _limit(self, kind: Kind) -> int:
        return self._settings.max_rule_changes_per_hour if kind == "rule" else self._settings.max_pcap_per_hour

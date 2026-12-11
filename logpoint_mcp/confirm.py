"""Preview/apply confirm tokens shared by every two-step change (alert rules, NDR tuning rules).

A token is an HMAC over the action and the exact plan, so it stops matching if the arguments or
the target changed between the preview and the apply. Tokens are single-use and expire.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from datetime import datetime, timezone
from typing import Any

from .logpoint.rule_format import canonical


class PolicyError(ValueError):
    """A change the policy refuses. The message tells the agent why and what to do instead."""


class ConfirmTokens:
    def __init__(self, *, key: bytes | None = None) -> None:
        # Tokens only need to survive between a preview and its apply, so a per-process key is enough.
        self._key = key or secrets.token_bytes(32)
        self._used: dict[str, float] = {}

    def issue(self, action: str, plan: Any, ttl_seconds: int) -> tuple[str, str]:
        """A confirm token for this exact plan, and when it expires (ISO-8601)."""
        expires = int(time.time()) + ttl_seconds
        token = f"{expires}.{self._sign(action, plan, expires)}"
        return token, datetime.fromtimestamp(expires, tz=timezone.utc).isoformat(timespec="seconds")

    def verify(self, token: str | None, action: str, plan: Any) -> None:
        if not token:
            raise PolicyError("confirm_token is required with dry_run=false. Run with dry_run=true first.")
        expires_text, _, signature = token.partition(".")
        if not expires_text.isdigit() or not signature:
            raise PolicyError("confirm_token is malformed. Run with dry_run=true to get a new one.")
        expires = int(expires_text)
        now = time.time()
        self._used = {sig: exp for sig, exp in self._used.items() if exp > now}
        if expires < now:
            raise PolicyError("confirm_token has expired. Run with dry_run=true again and get a new approval.")
        if signature in self._used:
            raise PolicyError("confirm_token was already used. Run with dry_run=true for a new change.")
        if not hmac.compare_digest(signature, self._sign(action, plan, expires)):
            raise PolicyError(
                "confirm_token doesn't match this change: the arguments differ from the preview, or the target "
                "changed since. Run with dry_run=true again and show the new preview."
            )
        self._used[signature] = expires

    def _sign(self, action: str, plan: Any, expires: int) -> str:
        message = f"{action}\n{expires}\n{canonical(plan)}".encode()
        digest = hmac.new(self._key, message, hashlib.sha256).digest()
        return base64.urlsafe_b64encode(digest).decode().rstrip("=")

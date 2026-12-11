"""NDR data shapes: trimmed notifications for the LLM, verdicts, and tuning rules.

Tuning ("notification") rule match syntax, taken from the NDR web UI (2026-12-09):
* category and description are regular expressions. The UI's "Exact" is the escaped value and
  "Contains" is `.*(<escaped>).*`. An empty string matches anything.
* source and destination carry a prefix: `*EMPTY` (no constraint), `*REGEX<regex>`, `*CIDR<cidr>`,
  `*IPRANGE<from-to>`, `*ASN<asn>` or `*DOMAIN<domain>`.
"""
from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

from ..logpoint.timerange import to_iso

Verdict = Literal["false_positive", "benign_true_positive", "malicious_true_positive", "unacknowledged"]
ACK_STATES: dict[str, str] = {
    "false_positive": "AckFP",
    "benign_true_positive": "AckTPB",
    "malicious_true_positive": "AckTPM",
    "unacknowledged": "NoAck",
}
VERDICT_LABELS = {v: k for k, v in ACK_STATES.items()}

# Raw-data fetch states in which a new extraction would be pointless.
PCAP_BUSY_OR_DONE = {"Scheduled", "Running", "Postponed", "Data"}

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
_REGEX_SPECIALS = re.compile(r"[.*+?^${}()|\[\]\\]")  # the UI's escape set


def check_uids(uids: list[str]) -> list[str]:
    clean = list(dict.fromkeys(u.strip().lower() for u in uids))
    bad = [u for u in clean if not _UUID.match(u)]
    if bad:
        raise ValueError(f"Invalid NDR notification uid(s) {bad}. A uid is a UUID (36 characters).")
    return clean


def is_uid(value: Any) -> bool:
    return isinstance(value, str) and bool(_UUID.match(value.strip()))


def regex_escape(text: str) -> str:
    return _REGEX_SPECIALS.sub(lambda m: "\\" + m.group(0), text)


def _host(info: dict[str, Any] | None) -> dict[str, Any] | None:
    if not info:
        return None
    host = {
        "address": info.get("hostAddr"),
        "name": info.get("hostName"),
        "domain": info.get("hostDomain"),
        "mac": info.get("macAddr"),
        "os": " ".join(str(x) for x in (info.get("osType"), info.get("osVersion")) if x) or None,
        "host_type": info.get("hostType"),
        "internal": info.get("localNet"),
        "first_seen": to_iso(info.get("firstSeen")),
        "last_seen": to_iso(info.get("lastSeen")),
        "users": info.get("users") or None,
        "asn": info.get("asnName"),
        "geo": info.get("geoIp"),
    }
    return {k: v for k, v in host.items() if v not in (None, "", [])}


def trim_notification(n: dict[str, Any]) -> dict[str, Any]:
    """The fields an analyst needs. Drops the embedded software inventory (~2 KB per notification)."""
    event = n.get("analysisEvent") or {}
    out = {
        "uid": n.get("uid"),
        "created": to_iso(n.get("creationTime")),
        "severity": n.get("severityLevel"),
        "category": event.get("category"),
        "short_description": event.get("shortDescription"),
        "description": n.get("description"),
        "score": event.get("score"),
        "verdict": VERDICT_LABELS.get(n.get("ackState"), n.get("ackState")),
        "source": _host(n.get("sourceHostInfo")),
        "destination": _host(n.get("destHostInfo")),
        "pcap_state": n.get("rawDataFetchState"),
        "metadata_state": n.get("metaDataFetchState"),
        "autoprevent_triggered": n.get("autoPreventTriggered"),
        "in_attack_chain": bool(n.get("chainOfEventsContext")),
        "tickets": n.get("tickets") or None,
    }
    return {k: v for k, v in out.items() if v not in (None, "", [])}


# --- Tuning rules ----------------------------------------------------------------------------------

TextMatch = Literal["exact", "contains", "regex"]
AddressMatch = Literal["exact", "regex", "cidr", "ip_range", "domain", "asn"]
RuleAction = Literal[
    "suppress", "change_severity", "set_verdict", "prevent_ticketing", "baseline", "as_message", "disable_prevent"
]
_ACTIONS = {
    "suppress": "WhiteList",
    "change_severity": "ChangeSevLevel",
    "set_verdict": "SetAckState",
    "prevent_ticketing": "PreventTicketing",
    "baseline": "BaseLining",
    "as_message": "AsMessage",
    "disable_prevent": "DisablePrevent",
}
RULE_ACTION_NAMES = {v: k for k, v in _ACTIONS.items()}
_ADDRESS_PREFIX = {"cidr": "*CIDR", "ip_range": "*IPRANGE", "domain": "*DOMAIN", "asn": "*ASN"}


class TuningRule(BaseModel):
    """An NDR notification rule. Narrow rules are safer: match a category plus a source or description."""

    action: RuleAction = Field(description=(
        "suppress: hide matching notifications. change_severity: set new_severity. set_verdict: acknowledge "
        "them with `verdict`. prevent_ticketing / disable_prevent: no tickets / no AutoPrevent blocking. "
        "baseline: treat as normal behaviour. as_message: downgrade to an informational message."
    ))
    category: str | None = Field(default=None, max_length=300, description="Notification category, e.g. 'ARP scan detected'.")
    category_match: TextMatch = "exact"
    description: str | None = Field(default=None, max_length=1000, description="Text in the notification description.")
    description_match: TextMatch = "contains"
    source: str | None = Field(default=None, max_length=300, description="Source address, CIDR, range, domain or ASN.")
    source_match: AddressMatch = "exact"
    destination: str | None = Field(default=None, max_length=300)
    destination_match: AddressMatch = "exact"
    new_severity: Literal["High", "Medium", "Low", "Other"] | None = None
    verdict: Verdict | None = None
    ranking: int = Field(default=50, ge=1, le=100, description="Rules with a lower ranking win when several match.")
    note: str = Field(min_length=10, max_length=400, description="Why the rule exists; shown in NDR.")
    enabled: bool = True

    @model_validator(mode="after")
    def _check(self) -> TuningRule:
        if not (self.category or self.description):
            raise ValueError("A tuning rule must match a category or a description; a rule without either is too broad.")
        if self.action == "change_severity" and not self.new_severity:
            raise ValueError("action=change_severity needs new_severity.")
        if self.action == "set_verdict" and not self.verdict:
            raise ValueError("action=set_verdict needs verdict.")
        return self

    def payload(self, note_prefix: str, rule_id: int | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {
            "sourceMatchValue": _address(self.source, self.source_match),
            "destMatchValue": _address(self.destination, self.destination_match),
            "categoryMatchValue": _text(self.category, self.category_match),
            "descriptionMatchValue": _text(self.description, self.description_match),
            "ruleAction": _ACTIONS[self.action],
            "newSeverityLevel": self.new_severity if self.action == "change_severity" else None,
            "defaultAckState": ACK_STATES[self.verdict] if self.action == "set_verdict" and self.verdict else None,
            "includedNetworks": None,
            "excludedNetworks": None,
            "includedNetworkGroups": None,
            "excludedNetworkGroups": None,
            "ranking": self.ranking,
            "note": f"{note_prefix} {self.note}",
            "timeWindows": [],
            "enabled": self.enabled,
        }
        if rule_id is not None:
            body["id"] = rule_id
        return body


def _text(value: str | None, match: TextMatch) -> str:
    if not value:
        return ""
    if match == "regex":
        return value
    escaped = regex_escape(value)
    return f".*({escaped}).*" if match == "contains" else escaped


def _address(value: str | None, match: AddressMatch) -> str:
    if not value:
        return "*EMPTY"
    if match == "regex":
        return "*REGEX" + value
    if match == "exact":
        return "*REGEX" + regex_escape(value)
    return _ADDRESS_PREFIX[match] + value


def trim_rule(rule: dict[str, Any], note_prefix: str) -> dict[str, Any]:
    out = {
        "rule_id": rule.get("id"),
        "action": RULE_ACTION_NAMES.get(rule.get("ruleAction"), rule.get("ruleAction")),
        "enabled": rule.get("enabled"),
        "category": rule.get("categoryMatchValue") or None,
        "description": rule.get("descriptionMatchValue") or None,
        "source": None if rule.get("sourceMatchValue") in (None, "*EMPTY") else rule.get("sourceMatchValue"),
        "destination": None if rule.get("destMatchValue") in (None, "*EMPTY") else rule.get("destMatchValue"),
        "new_severity": rule.get("newSeverityLevel"),
        "verdict": VERDICT_LABELS.get(rule.get("defaultAckState")),
        "ranking": rule.get("ranking"),
        "note": rule.get("note"),
        "match_count": rule.get("matchCount"),
        "last_match": rule.get("latestMatchTime"),
        "created": to_iso(rule.get("creationTime")) if isinstance(rule.get("creationTime"), (int, float)) else rule.get("creationTime"),
        "managed_by_this_server": str(rule.get("note") or "").startswith(note_prefix),
    }
    return {k: v for k, v in out.items() if v is not None}


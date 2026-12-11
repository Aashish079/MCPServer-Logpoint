"""NDR MCP tools end to end: fake Logpoint + fake NDR, real server and client code."""
from __future__ import annotations

import json
from email.parser import BytesParser

import httpx
import pytest
from mcp.server.fastmcp.exceptions import ToolError
from pydantic import ValidationError

from logpoint_mcp.ndr.model import TuningRule
from logpoint_mcp.server import create_server
from logpoint_mcp.services import Services

from .conftest import make_settings
from .test_ndr import FakeNDR, ndr_settings

INC = "a" * 24
OTHER_INC = "b" * 24
UID1 = "11111111-1111-4111-8111-111111111111"
UID2 = "22222222-2222-4222-8222-222222222222"
NDR_READS = {"ndr_get_incident_context", "ndr_get_notifications", "ndr_list_tuning_rules", "ndr_test_tuning_rule"}
NDR_WRITES = {"ndr_set_verdict", "ndr_extract_pcap", "ndr_save_tuning_rule", "ndr_delete_tuning_rule"}


def notification(uid: str, *, pcap: str = "NoFetch", category: str = "ARP scan detected") -> dict:
    return {
        "uid": uid, "creationTime": 1796600000.0, "severityLevel": "Low", "description": f"{category} from host",
        "ackState": "NoAck", "rawDataFetchState": pcap, "metaDataFetchState": "NoFetch",
        "analysisEvent": {"category": category, "shortDescription": category, "score": 0.4},
        "sourceHostInfo": {"hostAddr": "192.0.2.10", "localNet": True, "softwareAssets": {"1": {"name": "x" * 500}}},
    }


def form(request: httpx.Request) -> dict[str, str]:
    ctype = request.headers["content-type"]
    msg = BytesParser().parsebytes(f"Content-Type: {ctype}\r\n\r\n".encode() + request.read())
    return {p.get_param("name", header="content-disposition"): p.get_payload(decode=True).decode()
            for p in msg.get_payload()}


@pytest.fixture
def ndr_fake() -> FakeNDR:
    fake = FakeNDR()
    notes = {UID1: notification(UID1), UID2: notification(UID2, pcap="Data")}
    fake.routes["/api/notifications/get"] = lambda r: notes.get(r.url.params["uid"], httpx.Response(200))
    fake.routes["/api/notifications/get_cat_info"] = {"newDesc": {"reason": "Many ARP requests", "investigation": "Check host"}}
    fake.routes["/api/notifications/ack_state/update"] = "OK"
    fake.routes["/api/notifications/extract_rawdata"] = "OK"
    fake.routes["/api/notifications/rules/test"] = {
        "totalMatches": 2, "newlyMatched": 2, "noLongerMatches": 0, "alwaysOutRanked": 0, "newlyOutRanked": 0,
        "matchingNotifications": [{"notification": notes[UID1], "ruleMatch": {"matches": True}},
                                  {"notification": notes[UID2], "ruleMatch": {"matches": True}}],
    }
    fake.rules = [
        {"id": 1, "note": "added by an analyst", "ruleAction": "WhiteList", "categoryMatchValue": "ARP scan detected",
         "sourceMatchValue": "*EMPTY", "destMatchValue": "*EMPTY", "matchCount": 3, "enabled": True},
        {"id": 7, "note": "[MCP] scanner noise", "ruleAction": "ChangeSevLevel", "categoryMatchValue": "Port scan",
         "sourceMatchValue": "*EMPTY", "destMatchValue": "*EMPTY", "matchCount": 9, "enabled": True},
    ]
    fake.routes["/api/notifications/rules/list"] = lambda r: fake.rules

    def save(request: httpx.Request) -> str:
        body = json.loads(request.content)
        fake.rules.append({**body, "id": body.get("id", 8)})
        return "OK"

    fake.routes["/api/notifications/rules/save"] = save
    fake.routes["/api/notifications/rules/delete"] = "OK"
    return fake


@pytest.fixture
def incident_rows(fake):
    def rows(payload):
        if payload["requestData"]["incident_obj_id"] == INC:
            return {"success": True, "rows": [{"detection_id": UID1}, {"detection_id": UID2}, {"detection_id": UID1}]}
        return {"success": True, "rows": [{"host": "web01"}]}

    fake.on("get_data_from_incident", rows)
    fake.on("add_incident_comment", {"success": True})
    return fake


async def make(fake, ndr_fake, *, writes: bool = True, **ndr_overrides):
    settings = make_settings(allow_write_actions=writes)
    settings.ndr = ndr_settings(**ndr_overrides)
    services = Services.from_settings(settings, logpoint_client=fake.client(), ndr_client=ndr_fake.client())
    return create_server(settings, services), services


async def call(mcp, name, **arguments):
    _, structured = await mcp.call_tool(name, arguments)
    return structured


async def test_tool_registration(fake, ndr_fake):
    names = {t.name for t in await (create_server(make_settings(), Services.from_settings(make_settings(), logpoint_client=fake.client()))).list_tools()}
    assert not names & (NDR_READS | NDR_WRITES)
    mcp, services = await make(fake, ndr_fake, writes=False)
    names = {t.name for t in await mcp.list_tools()}
    assert NDR_READS <= names and not names & NDR_WRITES
    await services.aclose()
    mcp, services = await make(fake, ndr_fake)
    tools = {t.name: t for t in await mcp.list_tools()}
    assert NDR_WRITES <= set(tools)
    assert tools["ndr_delete_tuning_rule"].annotations.destructiveHint is True
    assert tools["ndr_test_tuning_rule"].annotations.readOnlyHint is True
    await services.aclose()


async def test_incident_context_trims_and_adds_guidance(fake, ndr_fake, incident_rows):
    mcp, services = await make(fake, ndr_fake, writes=False)
    result = await call(mcp, "ndr_get_incident_context", incident_obj_id=INC)
    assert [n["uid"] for n in result["notifications"]] == [UID1, UID2]  # duplicates collapsed
    assert "softwareAssets" not in json.dumps(result)
    assert result["notifications"][0]["verdict"] == "unacknowledged"
    assert result["category_guidance"]["ARP scan detected"]["investigation"] == "Check host"
    with pytest.raises(ToolError, match="isn't an NDR incident"):
        await call(mcp, "ndr_get_incident_context", incident_obj_id=OTHER_INC)
    await services.aclose()


async def test_set_verdict_acks_every_notification_and_comments(fake, ndr_fake, incident_rows):
    mcp, services = await make(fake, ndr_fake)
    result = await call(mcp, "ndr_set_verdict", verdict="false_positive", incident_ids=[INC], comment="Gateway ARP")
    assert result["set"] == [UID1, UID2] and not result["failed"]
    acks = [form(r) for r in ndr_fake.calls("/api/notifications/ack_state/update")]
    assert acks == [{"uid": UID1, "ackState": "AckFP"}, {"uid": UID2, "ackState": "AckFP"}]
    comment = fake.calls("add_incident_comment")[0]["requestData"]["states"][0]
    assert comment["_id"] == INC and "false_positive" in comment["comments"][0] and "Gateway ARP" in comment["comments"][0]
    await services.aclose()


async def test_set_verdict_needs_targets_and_valid_uids(fake, ndr_fake):
    mcp, services = await make(fake, ndr_fake)
    with pytest.raises(ToolError, match="Give incident_ids"):
        await call(mcp, "ndr_set_verdict", verdict="false_positive")
    with pytest.raises(ToolError, match="Invalid NDR notification uid"):
        await call(mcp, "ndr_set_verdict", verdict="false_positive", notification_uids=["not-a-uid"])
    await services.aclose()


async def test_extract_pcap_skips_done_and_rate_limits(fake, ndr_fake, incident_rows):
    mcp, services = await make(fake, ndr_fake, max_pcap_per_hour=1)
    result = await call(mcp, "ndr_extract_pcap", reason="Malicious beaconing confirmed", incident_ids=[INC])
    assert result["scheduled"] == [UID1] and result["skipped"] == {UID2: "Data"}
    assert [r.url.params["uid"] for r in ndr_fake.calls("/api/notifications/extract_rawdata")] == [UID1]
    with pytest.raises(ToolError, match="Rate limit"):
        await call(mcp, "ndr_extract_pcap", reason="Malicious beaconing confirmed", notification_uids=[UID1])
    await services.aclose()


async def test_save_tuning_rule_is_two_step(fake, ndr_fake):
    mcp, services = await make(fake, ndr_fake)
    rule = {"action": "change_severity", "new_severity": "Low", "category": "ARP scan detected",
            "source": "10.0.0.1", "note": "Gateway ARP storms are expected"}
    preview = await call(mcp, "ndr_save_tuning_rule", rule=rule, reason="Reduce gateway ARP noise")
    assert preview["dry_run"] and preview["test"]["total_matches"] == 2
    test_body = json.loads(ndr_fake.calls("/api/notifications/rules/test")[0].content)
    assert test_body["notificationRule"]["id"] == -1 and test_body["withHistory"] is False
    payload = preview["payload"]
    assert payload["sourceMatchValue"] == "*REGEX10\\.0\\.0\\.1"
    assert payload["note"].startswith("[MCP] ") and payload["ruleAction"] == "ChangeSevLevel"
    assert not ndr_fake.calls("/api/notifications/rules/save")

    with pytest.raises(ToolError, match="doesn't match"):
        await call(mcp, "ndr_save_tuning_rule", rule={**rule, "source": "10.0.0.2"}, reason="Reduce gateway ARP noise",
                   dry_run=False, confirm_token=preview["confirm_token"])
    applied = await call(mcp, "ndr_save_tuning_rule", rule=rule, reason="Reduce gateway ARP noise",
                         dry_run=False, confirm_token=preview["confirm_token"])
    assert applied["saved"] and applied["created"] and applied["rule_id"] == 8
    with pytest.raises(ToolError, match="already used"):
        await call(mcp, "ndr_save_tuning_rule", rule=rule, reason="Reduce gateway ARP noise",
                   dry_run=False, confirm_token=preview["confirm_token"])
    await services.aclose()


async def test_only_managed_rules_can_change(fake, ndr_fake):
    mcp, services = await make(fake, ndr_fake)
    rule = {"action": "suppress", "category": "ARP scan detected", "note": "Trying to change analyst rule"}
    with pytest.raises(ToolError, match="not created by this server"):
        await call(mcp, "ndr_save_tuning_rule", rule=rule, rule_id=1, reason="Change someone else's rule")
    with pytest.raises(ToolError, match="not created by this server"):
        await call(mcp, "ndr_delete_tuning_rule", rule_id=1, reason="Delete someone else's rule")

    preview = await call(mcp, "ndr_delete_tuning_rule", rule_id=7, reason="Scanner was decommissioned")
    assert preview["rule"]["managed_by_this_server"] is True
    ndr_fake.rules[1]["matchCount"] = 12  # new matches between preview and apply don't invalidate the token
    done = await call(mcp, "ndr_delete_tuning_rule", rule_id=7, reason="Scanner was decommissioned",
                      dry_run=False, confirm_token=preview["confirm_token"])
    assert done["deleted"] and ndr_fake.calls("/api/notifications/rules/delete")[0].url.params["id"] == "7"
    await services.aclose()


async def test_list_rules_marks_managed(fake, ndr_fake):
    mcp, services = await make(fake, ndr_fake, writes=False)
    result = await call(mcp, "ndr_list_tuning_rules")
    assert [(r["rule_id"], r["managed_by_this_server"], r["action"]) for r in result["rules"]] == [
        (1, False, "suppress"), (7, True, "change_severity")]
    await services.aclose()


def test_tuning_rule_validation_and_match_syntax():
    with pytest.raises(ValidationError, match="too broad"):
        TuningRule(action="suppress", source="10.0.0.1", note="no category or description")
    with pytest.raises(ValidationError, match="needs new_severity"):
        TuningRule(action="change_severity", category="X", note="missing the new severity")
    rule = TuningRule(action="set_verdict", verdict="benign_true_positive", category="Port scan (TCP)",
                      description="nessus", source="10.1.0.0/16", source_match="cidr", note="Vulnerability scanner")
    payload = rule.payload("[MCP]")
    assert payload["categoryMatchValue"] == "Port scan \\(TCP\\)"
    assert payload["descriptionMatchValue"] == ".*(nessus).*"
    assert payload["sourceMatchValue"] == "*CIDR10.1.0.0/16" and payload["destMatchValue"] == "*EMPTY"
    assert payload["defaultAckState"] == "AckTPB" and payload["newSeverityLevel"] is None

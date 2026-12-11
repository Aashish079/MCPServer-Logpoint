"""Logpoint NDR operations used by the MCP tools.

Facts verified against a live NDR (2026-12-09):
* NDR notifications are forwarded to Logpoint as incidents named "NDR - Notifications to Incidents"
  (rule query `norm_id="LogpointNDR"`). Each incident detail row's `detection_id` is the NDR notification
  `uid`, and `redirection_url` ends in `?nuid=<uid>`.
* `/api/notifications/list` returns at most 1000 notifications, and each one embeds the host's software
  inventory (~2.5 KB per notification), so tools must filter and trim.
* `/api/autoprevent/license` answers plain text ("yes"). Blocking also needs an SDN controller or the
  Azure NSG integration; `/api/config/autoprevent/sdncontroller/get` includes credential fields, so only
  booleans are taken from it.
* Acknowledgements are sent as multipart form data (`uid`, `ackState`), like the web UI does.
* `/api/notifications/rules/test` simulates a rule over past notifications and changes nothing. It
  ignores `maxResults`, so callers trim the matches.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from ..errors import NDRAPIError, NotFoundError
from .transport import NDRTransport


class NDRService:
    def __init__(self, transport: NDRTransport) -> None:
        self.transport = transport
        self._category_info: dict[str, dict[str, Any] | None] = {}

    # --- Status --------------------------------------------------------------------------------

    async def status(self) -> dict[str, Any]:
        """Sensor health, the API account's roles and whether AutoPrevent blocking can work."""
        health = await self.transport.get("/api/sysmgmt/health") or {}
        user = await self.transport.get("/api/user/current_user") or {}
        return {
            "health": {
                "control_plane_connected": health.get("cpConnectionOK"),
                "finished_booting": health.get("finishedBooting"),
            },
            "account_roles": user.get("roles", []),
            "autoprevent": await self.autoprevent_status(),
        }

    async def autoprevent_status(self) -> dict[str, Any]:
        license_text = await self.transport.get("/api/autoprevent/license")
        sdn = await self.transport.get("/api/config/autoprevent/sdncontroller/get") or {}
        azure = await self.transport.get("/api/config/integration/azure/status")
        licensed = str(license_text).strip().lower() == "yes"
        sdn_ready = bool(sdn.get("autopreventEnabled") and sdn.get("configurationValid") and sdn.get("sdnControllerHost"))
        azure_ready = str(azure).strip().upper() not in ("", "NONE", "UNAVAILABLE")
        return {
            "licensed": licensed,
            "sdn_controller_ready": sdn_ready,
            "azure_nsg_status": str(azure).strip() if azure is not None else None,
            "blocking_available": licensed and (sdn_ready or azure_ready),
        }

    # --- Notifications -------------------------------------------------------------------------

    async def get_notification(self, uid: str) -> dict[str, Any]:
        notification = await self.transport.get("/api/notifications/get", {"uid": uid})
        if not isinstance(notification, dict) or not notification.get("uid"):
            raise NotFoundError(f"NDR has no notification with uid {uid}.")
        return notification

    async def category_info(self, category: str) -> dict[str, Any] | None:
        """NDR's reason / investigation / mitigation text for a category (cached)."""
        if category not in self._category_info:
            try:
                info = await self.transport.get("/api/notifications/get_cat_info", {"category": category})
            except NDRAPIError:
                info = None
            text = (info or {}).get("newDesc") if isinstance(info, dict) else None
            self._category_info[category] = (
                {k: v for k, v in text.items() if v} if isinstance(text, dict) else None
            )
        return self._category_info[category]

    async def set_ack_state(self, uid: str, ack_state: str) -> None:
        await self.transport.post(
            "/api/notifications/ack_state/update", form={"uid": uid, "ackState": ack_state}, idempotent=True
        )

    async def schedule_raw_data(self, uid: str) -> Any:
        return await self.transport.post("/api/notifications/extract_rawdata", params={"uid": uid})

    # --- Tuning rules --------------------------------------------------------------------------

    async def list_rules(self) -> list[dict[str, Any]]:
        rules = await self.transport.get("/api/notifications/rules/list")
        return rules if isinstance(rules, list) else []

    async def get_rule(self, rule_id: int) -> dict[str, Any]:
        for rule in await self.list_rules():
            if rule.get("id") == rule_id:
                return rule
        raise NotFoundError(f"NDR has no tuning rule with id {rule_id}. See ndr_list_tuning_rules.")

    async def test_rule(self, payload: dict[str, Any], since_epoch: float) -> dict[str, Any]:
        existing = payload.get("id")
        body = {
            "from": datetime.fromtimestamp(since_epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "inContext": True,
            "withHistory": existing is not None,
            "notificationRule": {**payload, "id": existing if existing is not None else -1},
        }
        result = await self.transport.post("/api/notifications/rules/test", json=body, idempotent=True)
        if not isinstance(result, dict):
            raise NDRAPIError(f"NDR's rule test returned an unexpected {type(result).__name__}.")
        return result

    async def save_rule(self, payload: dict[str, Any]) -> Any:
        return await self.transport.post("/api/notifications/rules/save", json=payload)

    async def delete_rule(self, rule_id: int) -> Any:
        return await self.transport.post("/api/notifications/rules/delete", params={"id": rule_id}, json={})

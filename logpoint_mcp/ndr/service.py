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
"""
from __future__ import annotations

from typing import Any

from .transport import NDRTransport


class NDRService:
    def __init__(self, transport: NDRTransport) -> None:
        self.transport = transport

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

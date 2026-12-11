"""NDR transport and service against a fake NDR behind httpx.MockTransport."""
from __future__ import annotations

import secrets
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from pydantic import ValidationError

from logpoint_mcp.config import NDRSettings
from logpoint_mcp.errors import NDRAPIError, NDRAuthError, NDRError
from logpoint_mcp.ndr import NDRService, NDRTransport

NDR_URL = "https://ndr.test"
USER = "ndr-api"
PASSWORD = secrets.token_urlsafe(16)


class FakeNDR:
    """Form login plus a cookie session, like the real NDR. Set `expire()` to end the session."""

    def __init__(self) -> None:
        self.valid_session: str | None = None
        self.logins = 0
        self.requests: list[httpx.Request] = []
        # path -> httpx.Response, JSON-able data, or a callable taking the request
        self.routes: dict[str, Any] = {}

    def expire(self) -> None:
        self.valid_session = None

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.path == "/auth/loginp":
            form = parse_qs(request.content.decode())
            if form.get("username") == [USER] and form.get("password") == [PASSWORD]:
                self.logins += 1
                self.valid_session = f"s{self.logins}"
                return httpx.Response(302, headers={
                    "Location": f"{NDR_URL}/", "Set-Cookie": f"JSESSIONID={self.valid_session}; Path=/; Secure; HttpOnly",
                })
            return httpx.Response(302, headers={"Location": f"{NDR_URL}/auth/login.html?loginfailed"})
        if self.valid_session is None or request.headers.get("cookie") != f"JSESSIONID={self.valid_session}":
            return httpx.Response(302, headers={"Location": f"{NDR_URL}/auth/login.html?loginfailed"})
        route = self.routes.get(request.url.path)
        if route is None:
            return httpx.Response(404, text="Not Found")
        if callable(route):
            route = route(request)
        if isinstance(route, httpx.Response):
            return route
        if isinstance(route, str):
            return httpx.Response(200, text=route, headers={"content-type": "text/plain"})
        return httpx.Response(200, json=route)

    def calls(self, path: str) -> list[httpx.Request]:
        return [r for r in self.requests if r.url.path == path]

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(base_url=NDR_URL, transport=httpx.MockTransport(self.handler))


def ndr_settings(**overrides) -> NDRSettings:
    return NDRSettings(**{"url": NDR_URL, "username": USER, "password": PASSWORD, "max_retries": 0, **overrides})


@pytest.fixture
def fake() -> FakeNDR:
    return FakeNDR()


@pytest.fixture
async def transport(fake: FakeNDR):
    t = NDRTransport(ndr_settings(), fake.client())
    yield t
    await t.aclose()


def test_plain_http_url_is_rejected():
    with pytest.raises(ValidationError, match="https://"):
        ndr_settings(url="http://ndr.test")


def test_url_whitespace_is_stripped_and_blank_means_disabled():
    assert ndr_settings(url="  https://ndr.test/ ").base_url == NDR_URL
    assert not NDRSettings(url="  ").enabled
    assert not NDRSettings().enabled


def test_transport_requires_configuration():
    with pytest.raises(NDRError, match="NDR_URL"):
        NDRTransport(NDRSettings())


async def test_logs_in_once_and_reuses_the_session(transport, fake):
    fake.routes["/api/ping"] = httpx.Response(200, json={"ok": True})
    assert await transport.get("/api/ping") == {"ok": True}
    assert await transport.get("/api/ping") == {"ok": True}
    assert fake.logins == 1


async def test_logs_in_again_when_the_session_expires(transport, fake):
    fake.routes["/api/ping"] = httpx.Response(200, json={"ok": True})
    await transport.get("/api/ping")
    fake.expire()
    assert await transport.get("/api/ping") == {"ok": True}
    assert fake.logins == 2


async def test_wrong_password_raises_auth_error_without_the_password(fake):
    t = NDRTransport(ndr_settings(password="wrong-" + PASSWORD), fake.client())
    with pytest.raises(NDRAuthError) as info:
        await t.get("/api/ping")
    assert PASSWORD not in str(info.value)
    await t.aclose()


async def test_forbidden_and_http_errors(transport, fake):
    fake.routes["/api/user/list"] = httpx.Response(403)
    fake.routes["/api/broken"] = httpx.Response(500, text="boom")
    with pytest.raises(NDRAuthError, match="not allowed"):
        await transport.get("/api/user/list")
    with pytest.raises(NDRAPIError, match="HTTP 500"):
        await transport.get("/api/broken")


async def test_text_and_empty_bodies(transport, fake):
    fake.routes["/api/autoprevent/license"] = httpx.Response(200, text="yes", headers={"content-type": "text/plain"})
    fake.routes["/api/autoprevent/sdnstatus"] = httpx.Response(200)
    assert await transport.get("/api/autoprevent/license") == "yes"
    assert await transport.get("/api/autoprevent/sdnstatus") is None


async def test_connection_errors_never_leak_the_password():
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"refused {request.content.decode()}")

    t = NDRTransport(ndr_settings(), httpx.AsyncClient(base_url=NDR_URL, transport=httpx.MockTransport(refuse)))
    with pytest.raises(NDRError) as info:
        await t.get("/api/ping")
    assert PASSWORD not in str(info.value)
    await t.aclose()


async def test_status_reports_blocking_unavailable_without_controller(transport, fake):
    fake.routes.update({
        "/api/sysmgmt/health": httpx.Response(200, json={"cpConnectionOK": True, "finishedBooting": True}),
        "/api/user/current_user": httpx.Response(200, json={"roles": ["ANALYST2", "SOC3"], "password": "x"}),
        "/api/autoprevent/license": httpx.Response(200, text="yes", headers={"content-type": "text/plain"}),
        "/api/config/autoprevent/sdncontroller/get": httpx.Response(200, json={
            "autopreventEnabled": False, "configurationValid": False, "sdnControllerHost": None, "password": "secret",
        }),
        "/api/config/integration/azure/status": httpx.Response(
            200, text="UNAVAILABLE", headers={"content-type": "text/plain"}),
    })
    status = await NDRService(transport).status()
    assert status["health"] == {"control_plane_connected": True, "finished_booting": True}
    assert status["account_roles"] == ["ANALYST2", "SOC3"]
    assert status["autoprevent"]["licensed"] is True
    assert status["autoprevent"]["blocking_available"] is False
    assert "secret" not in str(status) and "password" not in str(status)

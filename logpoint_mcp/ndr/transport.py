"""Low-level access to the Logpoint NDR REST API.

NDR has no API keys. A client logs in through the web form (`POST /auth/loginp` with `username` and
`password`) and then sends the `JSESSIONID` cookie. An expired or missing session is answered with a
redirect to `/auth/login.html`, so this transport logs in on first use and again when the session ends.
Verified against a live NDR on 2026-12-09.
"""
from __future__ import annotations

import asyncio
from typing import Any

import httpx

from ..config import NDRSettings
from ..errors import NDRAPIError, NDRAuthError, NDRError
from ..http import body_snippet, build_client, describe_error, request_with_retries

LOGIN_PATH = "/auth/loginp"
_REDIRECTS = {301, 302, 303, 307, 308}


class NDRTransport:
    def __init__(self, settings: NDRSettings, client: httpx.AsyncClient | None = None) -> None:
        if not settings.enabled:
            raise NDRError("NDR is not configured (set NDR_URL, NDR_USERNAME and NDR_PASSWORD).")
        self.settings = settings
        self._client = client or build_client(
            base_url=settings.base_url,
            timeout=settings.timeout_seconds,
            verify=settings.verify,
        )
        self._lock = asyncio.Lock()
        self._session = 0  # increments on every successful login

    async def aclose(self) -> None:
        await self._client.aclose()

    async def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        return await self.request("GET", path, idempotent=True, params=params)

    async def post(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: Any = None,
        form: dict[str, str] | None = None,
        idempotent: bool = False,
    ) -> Any:
        """`form` is sent as multipart/form-data, as the NDR web UI does for acknowledgements."""
        kwargs: dict[str, Any] = {"params": params}
        if form is not None:
            kwargs["files"] = {key: (None, value) for key, value in form.items()}
        elif json is not None:
            kwargs["json"] = json
        return await self.request("POST", path, idempotent=idempotent, **kwargs)

    async def request(self, method: str, path: str, *, idempotent: bool, **kwargs: Any) -> Any:
        session = self._session or await self._login(0)
        response = await self._send(method, path, idempotent=idempotent, **kwargs)
        if _session_ended(response):
            await self._login(session)
            response = await self._send(method, path, idempotent=idempotent, **kwargs)
            if _session_ended(response):
                raise NDRAuthError(f"NDR ended the session again right after logging in ({method} {path}).")
        return _parse(response, method, path)

    async def _login(self, stale_session: int) -> int:
        """Log in unless another task already replaced `stale_session`. Returns the current session number."""
        async with self._lock:
            if self._session != stale_session:
                return self._session
            self._client.cookies.clear()
            form = {
                "username": self.settings.username or "",
                "password": self.settings.password.get_secret_value() if self.settings.password else "",
                "redirectTo": "",
            }
            # The login has no side effects, so it is safe to retry.
            response = await self._send("POST", LOGIN_PATH, idempotent=True, data=form)
            location = response.headers.get("location", "")
            if response.status_code not in _REDIRECTS or "/auth/login" in location:
                raise NDRAuthError(
                    "NDR rejected the login for NDR_USERNAME (wrong password, locked or banned account, or MFA enabled)."
                )
            self._session += 1
            return self._session

    async def _send(self, method: str, path: str, *, idempotent: bool, **kwargs: Any) -> httpx.Response:
        try:
            return await request_with_retries(
                self._client,
                method,
                f"/{path.lstrip('/')}",
                idempotent=idempotent,
                max_retries=self.settings.max_retries,
                **kwargs,
            )
        except httpx.HTTPError as exc:
            # The root cause helps with TLS and DNS problems, but it could echo the login body, so scrub the password.
            detail = describe_error(exc)
            password = self.settings.password.get_secret_value() if self.settings.password else ""
            if password:
                detail = detail.replace(password, "***")
            raise NDRError(f"Could not reach NDR for {method} {path}: {detail}") from None


def _session_ended(response: httpx.Response) -> bool:
    if response.status_code == 401:
        return True
    return response.status_code in _REDIRECTS and "/auth/login" in response.headers.get("location", "")


def _parse(response: httpx.Response, method: str, path: str) -> Any:
    if response.status_code == 403:
        raise NDRAuthError(f"The NDR account is not allowed to call {method} {path} (HTTP 403).")
    if response.is_error or response.status_code in _REDIRECTS:
        raise NDRAPIError(f"{method} {path} returned HTTP {response.status_code}: {body_snippet(response)}")
    if not response.content:
        return None
    if "json" in response.headers.get("content-type", ""):
        try:
            return response.json()
        except ValueError:
            raise NDRAPIError(f"{method} {path} returned invalid JSON: {body_snippet(response)}") from None
    return response.text

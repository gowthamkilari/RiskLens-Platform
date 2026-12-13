"""Best-effort client for posting events to the audit service."""
import json
import logging

import httpx

from .logs import request_id_var

log = logging.getLogger(__name__)

MAX_DETAIL_BYTES = 4000


class AuditClient:
    def __init__(self, base_url: str, internal_token: str, source: str,
                 timeout: float = 2.0):
        self.source = source
        self._headers = {"X-Internal-Token": internal_token}
        self._url = base_url.rstrip("/") + "/events"
        self._timeout = timeout
        self._sync = httpx.Client(timeout=timeout)
        self._async: httpx.AsyncClient | None = None

    def _payload(self, actor: str, action: str, resource: str, detail: dict | None) -> dict:
        detail_text = json.dumps(detail or {}, sort_keys=True, default=str)
        if len(detail_text.encode("utf-8")) > MAX_DETAIL_BYTES:
            detail = {"truncated": True}
        return {
            "actor": actor, "action": action, "resource": resource,
            "source": self.source, "detail": detail or {},
        }

    def emit(self, actor: str, action: str, resource: str, detail: dict | None = None) -> None:
        headers = {**self._headers, "X-Request-ID": request_id_var.get()}
        try:
            resp = self._sync.post(self._url, json=self._payload(actor, action, resource, detail),
                                   headers=headers)
            if resp.status_code >= 300:
                log.warning("audit service rejected event: %s", resp.status_code)
        except httpx.HTTPError as exc:
            log.warning("could not reach audit service: %s", exc)

    async def aemit(self, actor: str, action: str, resource: str, detail: dict | None = None) -> None:
        if self._async is None:
            self._async = httpx.AsyncClient(timeout=self._timeout)
        headers = {**self._headers, "X-Request-ID": request_id_var.get()}
        try:
            resp = await self._async.post(self._url, json=self._payload(actor, action, resource, detail),
                                          headers=headers)
            if resp.status_code >= 300:
                log.warning("audit service rejected event: %s", resp.status_code)
        except httpx.HTTPError as exc:
            log.warning("could not reach audit service: %s", exc)

    async def aclose(self) -> None:
        if self._async is not None:
            await self._async.aclose()
        self._sync.close()

"""Local LLM provider speaking the Ollama-compatible ``/api/chat`` protocol (stdlib urllib only).

Evidence must not leave the machine/LAN without cloud consent, so only loopback, private-network and
link-local addresses (or single-label / .local / .lan host names) are accepted. System proxies are
ignored so a local request is never routed through an external proxy, and redirects are refused.
"""

from __future__ import annotations

import ipaddress
import json
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlparse

from cleancore.ai._http import build_opener
from cleancore.ai.schemas import AIOutputError, AIUnavailable
from cleancore.core.config import Settings

DEFAULT_TIMEOUT = 120.0
_LOCAL_SUFFIXES = (".local", ".lan", ".home.arpa", ".internal", ".localhost")


def is_local_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    host = parsed.hostname.lower()
    if host == "localhost" or host.endswith(_LOCAL_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "." not in host  # single-label LAN host name
    return ip.is_loopback or ip.is_private or ip.is_link_local


class LocalProvider:
    name = "local"

    def __init__(self, settings: Settings, timeout: float = DEFAULT_TIMEOUT) -> None:
        self.base_url = (settings.ollama_url or "").rstrip("/")
        self.model = settings.ollama_model
        self.timeout = timeout
        self._opener = build_opener(urllib.request.ProxyHandler({}))  # no proxies, no redirects

    def _check_url(self) -> None:
        if not is_local_url(self.base_url):
            raise AIUnavailable(
                f"Local AI URL {self.base_url!r} is not a loopback/LAN address; refusing to send evidence."
            )

    def _request(self, path: str, payload: dict[str, Any] | None, timeout: float) -> dict[str, Any]:
        self._check_url()
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(
            self.base_url + path,
            data=data,
            method="POST" if data is not None else "GET",
            headers={"Content-Type": "application/json"},
        )
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                body = resp.read(8 * 1024 * 1024)
        except urllib.error.HTTPError as exc:
            raise AIUnavailable(f"Local AI returned HTTP {exc.code}.") from exc
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            raise AIUnavailable(f"Local AI at {self.base_url} is not reachable: {exc}") from exc
        try:
            parsed = json.loads(body.decode("utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            raise AIOutputError("Local AI returned a non-JSON HTTP response.") from exc
        if not isinstance(parsed, dict):
            raise AIOutputError("Local AI returned an unexpected response.")
        return parsed

    def available(self) -> tuple[bool, str]:
        """Return (ok, detail) using ``/api/tags``. Never raises."""
        try:
            tags = self._request("/api/tags", None, timeout=min(self.timeout, 5.0))
        except (AIUnavailable, AIOutputError) as exc:
            return False, str(exc)
        names = [str(m.get("name", "")) for m in tags.get("models", []) if isinstance(m, dict)]
        if self.model and names and not any(n == self.model or n.split(":")[0] == self.model for n in names):
            return False, f"Model {self.model!r} is not installed (available: {', '.join(names[:8])})."
        return True, f"{len(names)} model(s) available"

    def complete(self, system: str, user: str, schema: dict[str, Any] | None = None) -> str:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "stream": False,
            "format": schema if schema else "json",
            "options": {"temperature": 0},
        }
        response = self._request("/api/chat", payload, timeout=self.timeout)
        message = response.get("message")
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str):
            raise AIOutputError("Local AI response has no message content.")
        return content

"""Cloud LLM provider (OpenAI-compatible chat completions).

* Requires explicit user consent (``settings.cloud_consent``) and an https URL.
* The API key comes from the ``CLEANCORE_CLOUD_API_KEY`` environment variable or, if the optional
  ``keyring`` package is installed, from the Windows Credential Manager (service ``CleanCoreAI``,
  user ``cloud_api_key``). It is never stored in settings.json, never logged, never put in errors.
* Only the minimized evidence text built by :func:`cleancore.ai.analyst.build_evidence` is sent.
  This class has no way to upload files or binary content.
* HTTP redirects are refused (the API key must never follow a redirect to another URL).
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlparse

from cleancore.ai._http import build_opener
from cleancore.ai.schemas import AIOutputError, AIUnavailable, ConsentRequired
from cleancore.core.config import Settings

ENV_KEY = "CLEANCORE_CLOUD_API_KEY"
KEYRING_SERVICE = "CleanCoreAI"
KEYRING_USER = "cloud_api_key"
DEFAULT_TIMEOUT = 120.0


def get_api_key() -> str | None:
    key = os.environ.get(ENV_KEY, "").strip()
    if key:
        return key
    try:
        import keyring  # type: ignore[import-not-found]
    except ImportError:
        return None
    try:
        stored = keyring.get_password(KEYRING_SERVICE, KEYRING_USER)
    except Exception:  # noqa: BLE001 - keyring backends raise arbitrary errors; never leak details
        return None
    return stored.strip() if stored else None


def store_api_key(key: str) -> bool:
    """Store the key in the OS credential store if ``keyring`` is available. Returns success."""
    try:
        import keyring  # type: ignore[import-not-found]

        keyring.set_password(KEYRING_SERVICE, KEYRING_USER, key)
        return True
    except Exception:  # noqa: BLE001 - optional backend; report failure only
        return False


class CloudProvider:
    name = "cloud"

    def __init__(self, settings: Settings, timeout: float = DEFAULT_TIMEOUT) -> None:
        if not settings.cloud_consent:
            raise ConsentRequired("Cloud AI requires your explicit consent in Settings.")
        self.settings = settings
        self.base_url = (settings.cloud_base_url or "").rstrip("/")
        self.model = settings.cloud_model
        self.timeout = timeout
        # Redirects are refused: urllib would otherwise forward the Authorization header to the new
        # location, even a plain http:// URL on another host.
        self._opener = build_opener()
        parsed = urlparse(self.base_url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise AIUnavailable("Cloud AI base URL must be an https:// URL.")
        if not self.model:
            raise AIUnavailable("No cloud model configured.")

    def complete(self, system: str, user: str, schema: dict[str, Any] | None = None) -> str:
        if not self.settings.cloud_consent:  # re-checked at send time
            raise ConsentRequired("Cloud AI requires your explicit consent in Settings.")
        key = get_api_key()
        if not key:
            raise AIUnavailable(
                f"No cloud API key: set {ENV_KEY} or store it in Windows Credential Manager (keyring)."
            )
        payload = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "temperature": 0,
            "response_format": {"type": "json_object"},
        }
        req = urllib.request.Request(
            self.base_url + "/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
        )
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                body = resp.read(8 * 1024 * 1024)
        except urllib.error.HTTPError as exc:
            raise AIUnavailable(f"Cloud AI returned HTTP {exc.code}.") from None
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            raise AIUnavailable(f"Cloud AI is not reachable ({type(exc).__name__}).") from None
        try:
            data = json.loads(body.decode("utf-8", errors="replace"))
            content = data["choices"][0]["message"]["content"]
        except (json.JSONDecodeError, KeyError, IndexError, TypeError) as exc:
            raise AIOutputError("Cloud AI returned an unexpected response.") from exc
        if not isinstance(content, str):
            raise AIOutputError("Cloud AI response has no text content.")
        return content

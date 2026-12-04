"""HTTP helpers shared by the AI providers.

The AI endpoints never need redirects. urllib's default opener follows 301/302/303/307/308 and keeps the
request headers (including ``Authorization``), even when the new location is a plain ``http://`` URL or a
different host. :class:`NoRedirectHandler` refuses every redirect instead, so evidence and the API key only
ever go to the configured URL.
"""

from __future__ import annotations

import urllib.request
from typing import Any

from cleancore.ai.schemas import RedirectRefused


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(  # type: ignore[override]
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        try:
            fp.close()
        except Exception:  # noqa: BLE001, S110 - closing the redirect body is best effort
            pass
        raise RedirectRefused(
            f"AI endpoint answered with HTTP {code} redirect; redirects are refused so evidence and "
            "credentials are only sent to the configured URL. Configure the final URL directly."
        )


def build_opener(*handlers: urllib.request.BaseHandler) -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(*handlers, NoRedirectHandler())

"""
http_headers.py
----------------
Responsibility: Fetch the raw HTTP response headers from the target,
trying HTTPS first and falling back to HTTP. This is the raw data
source; security_headers.py later interprets these headers for
missing protections. Keeping "fetch" and "analyze" as separate
modules means either can be tested, replaced, or reused on its own.
"""

from __future__ import annotations
from typing import Dict, Any

import requests

REQUEST_TIMEOUT = 8
USER_AGENT = "WebReconFramework/1.0 (+educational recon tool; authorized-use-only)"


def get_http_headers(domain: str) -> Dict[str, Any]:
    """
    Attempts an HTTPS request first, then HTTP, following redirects.

    Returns:
        {
            "final_url": str | None,
            "status_code": int | None,
            "scheme_used": "https" | "http" | None,
            "headers": dict,
            "error": str | None
        }
    """
    result: Dict[str, Any] = {
        "final_url": None,
        "status_code": None,
        "scheme_used": None,
        "headers": {},
        "error": None,
    }

    headers_sent = {"User-Agent": USER_AGENT}
    last_error = None

    for scheme in ("https", "http"):
        url = f"{scheme}://{domain}"
        try:
            response = requests.get(
                url,
                headers=headers_sent,
                timeout=REQUEST_TIMEOUT,
                allow_redirects=True,
            )
            result["final_url"] = response.url
            result["status_code"] = response.status_code
            result["scheme_used"] = scheme
            result["headers"] = dict(response.headers)
            return result
        except requests.exceptions.RequestException as exc:
            last_error = f"{scheme.upper()} request failed: {exc}"
            continue

    result["error"] = last_error or "Both HTTPS and HTTP requests failed."
    return result

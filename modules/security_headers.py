"""
security_headers.py
----------------
Responsibility: Interpret HTTP headers already fetched by
http_headers.py and flag common, well-known security misconfigurations.
This module does NOT make any network requests itself -- it is a pure
analysis function, which makes it trivially unit-testable and reusable
against headers from any source (e.g. a saved HAR file).

This is intentionally a checklist of well-documented OWASP Secure
Headers Project recommendations, not a vulnerability scanner. It flags
*absence* of protections; it does not confirm exploitability.
"""

from __future__ import annotations
from typing import Dict, Any, List

# Header name -> (human label, short explanation of the risk if missing)
SECURITY_HEADERS_CHECKLIST = {
    "Strict-Transport-Security": (
        "HSTS",
        "Without HSTS, browsers may be tricked into connecting over "
        "plain HTTP, exposing traffic to downgrade/interception attacks.",
    ),
    "Content-Security-Policy": (
        "CSP",
        "Without a CSP, the site has no browser-enforced allowlist for "
        "scripts/styles/frames, increasing exposure to XSS impact.",
    ),
    "X-Frame-Options": (
        "X-Frame-Options",
        "Without this (or an equivalent frame-ancestors CSP directive), "
        "the site may be vulnerable to clickjacking via iframe embedding.",
    ),
    "X-Content-Type-Options": (
        "X-Content-Type-Options",
        "Without 'nosniff', browsers may MIME-sniff responses, which can "
        "enable certain content-injection attacks.",
    ),
    "Referrer-Policy": (
        "Referrer-Policy",
        "Without this, full URLs (potentially with sensitive query "
        "params) may leak to third parties via the Referer header.",
    ),
    "Permissions-Policy": (
        "Permissions-Policy",
        "Without this, the site does not explicitly restrict browser "
        "features (camera, geolocation, etc) for embedded/third-party content.",
    ),
}

# Headers that unnecessarily reveal server/technology stack details.
BANNER_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"]


def analyze_security_headers(headers: Dict[str, str]) -> Dict[str, Any]:
    """
    Given a dict of response headers (case may vary by server), return:
        {
            "missing": [{"header": ..., "label": ..., "risk": ...}, ...],
            "present": [header names that ARE set from the checklist],
            "banner_exposure": [{"header": ..., "value": ...}, ...],
            "https_enforced_via_hsts": bool
        }
    """
    # Normalize header lookup to be case-insensitive, since HTTP headers
    # are case-insensitive but Python dicts are not.
    normalized = {k.lower(): v for k, v in headers.items()}

    missing: List[Dict[str, str]] = []
    present: List[str] = []

    for header_name, (label, risk) in SECURITY_HEADERS_CHECKLIST.items():
        if header_name.lower() in normalized:
            present.append(header_name)
        else:
            missing.append({"header": header_name, "label": label, "risk": risk})

    banner_exposure = [
        {"header": h, "value": normalized[h.lower()]}
        for h in BANNER_HEADERS
        if h.lower() in normalized
    ]

    return {
        "missing": missing,
        "present": present,
        "banner_exposure": banner_exposure,
        "https_enforced_via_hsts": "strict-transport-security" in normalized,
    }

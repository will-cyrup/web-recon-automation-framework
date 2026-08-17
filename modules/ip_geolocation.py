"""
ip_geolocation.py
----------------
Responsibility: Resolve the domain's IP address(es) and, best-effort,
look up coarse geolocation for the primary IP using a free public API.

Geolocation of an IP is inherently approximate (it identifies the
hosting provider / ISP allocation, not a physical building), and we
say so explicitly in the report rather than presenting it as precise.

We use ip-api.com's free, no-key JSON endpoint. If it's unreachable
(offline, rate-limited, blocked), geolocation is simply omitted --
the IP resolution itself is independent and still succeeds.
"""

from __future__ import annotations
from typing import Dict, Any
import socket

import requests

GEO_API_URL = "http://ip-api.com/json/{ip}"
REQUEST_TIMEOUT = 6


def get_ip_and_geolocation(domain: str) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "ip_address": None,
        "geolocation": None,
        "error": None,
    }

    # Step 1: resolve the hostname to an IP. This is independent of
    # the DNS module above (which queries record types directly) --
    # this uses the system resolver the way a browser actually would.
    try:
        ip_address = socket.gethostbyname(domain)
        result["ip_address"] = ip_address
    except socket.gaierror as exc:
        result["error"] = f"Could not resolve hostname to an IP address: {exc}"
        return result

    # Step 2: best-effort geolocation lookup. Failure here is NOT
    # treated as a module-level error -- it's a soft "unavailable".
    try:
        response = requests.get(
            GEO_API_URL.format(ip=ip_address), timeout=REQUEST_TIMEOUT
        )
        data = response.json()
        if data.get("status") == "success":
            result["geolocation"] = {
                "country": data.get("country"),
                "region": data.get("regionName"),
                "city": data.get("city"),
                "isp": data.get("isp"),
                "org": data.get("org"),
                "as": data.get("as"),
            }
        else:
            result["geolocation"] = None
    except Exception:
        result["geolocation"] = None

    return result

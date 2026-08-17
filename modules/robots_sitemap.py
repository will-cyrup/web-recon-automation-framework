"""
robots_sitemap.py
----------------
Responsibility: Fetch and lightly parse /robots.txt and /sitemap.xml.

These are two of the most useful low-noise recon sources: robots.txt
often reveals paths an owner considers "sensitive enough to hide from
crawlers" (admin panels, staging paths, internal tools), and sitemap.xml
enumerates the site's known public structure. We fetch both as plain
text over HTTP(S) -- no crawling, no following of listed links.
"""

from __future__ import annotations
from typing import Dict, Any

import requests

REQUEST_TIMEOUT = 8
USER_AGENT = "WebReconFramework/1.0 (+educational recon tool; authorized-use-only)"
MAX_CHARS_STORED = 4000  # keep the report readable; huge sitemaps get truncated


def _fetch_text(url: str) -> Dict[str, Any]:
    try:
        response = requests.get(
            url, headers={"User-Agent": USER_AGENT}, timeout=REQUEST_TIMEOUT
        )
        if response.status_code == 200 and response.text.strip():
            text = response.text
            truncated = len(text) > MAX_CHARS_STORED
            return {
                "found": True,
                "status_code": response.status_code,
                "content": text[:MAX_CHARS_STORED],
                "truncated": truncated,
                "error": None,
            }
        return {
            "found": False,
            "status_code": response.status_code,
            "content": None,
            "truncated": False,
            "error": None,
        }
    except requests.exceptions.RequestException as exc:
        return {
            "found": False,
            "status_code": None,
            "content": None,
            "truncated": False,
            "error": str(exc),
        }


def get_robots_and_sitemap(domain: str, scheme: str = "https") -> Dict[str, Any]:
    robots = _fetch_text(f"{scheme}://{domain}/robots.txt")
    sitemap = _fetch_text(f"{scheme}://{domain}/sitemap.xml")

    # If a sitemap URL is declared inside robots.txt, note it -- it may
    # differ from the default /sitemap.xml path.
    declared_sitemaps = []
    if robots["found"] and robots["content"]:
        for line in robots["content"].splitlines():
            line = line.strip()
            if line.lower().startswith("sitemap:"):
                declared_sitemaps.append(line.split(":", 1)[1].strip())

    return {
        "robots_txt": robots,
        "sitemap_xml": sitemap,
        "declared_sitemaps": declared_sitemaps,
    }

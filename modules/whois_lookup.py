"""
whois_lookup.py
----------------
Responsibility: Query WHOIS registration data for a target domain.

WHOIS is a request/response protocol (RFC 3912) that queries domain
registrars for public registration records. We use the `python-whois`
library, which wraps the OS `whois` client / raw socket queries and
normalizes the (very inconsistent) text formats registrars return.

This module has exactly one job: given a domain, return a clean dict
of registration facts. It never prints, never writes files, and never
raises an unhandled exception -- callers get a dict back either way.
"""

from __future__ import annotations
from typing import Any, Dict
import datetime


def _first_or_none(value: Any) -> Any:
    """WHOIS fields are sometimes a single value, sometimes a list of
    duplicates (e.g. multiple date entries from different registrar
    fields). Normalize to a single representative value."""
    if isinstance(value, list):
        return value[0] if value else None
    return value


def _stringify_date(value: Any) -> str | None:
    val = _first_or_none(value)
    if val is None:
        return None
    if isinstance(val, (datetime.date, datetime.datetime)):
        return val.isoformat()
    return str(val)


def get_whois_info(domain: str) -> Dict[str, Any]:
    """
    Fetch WHOIS registration data for `domain`.

    Returns a dict with keys:
        registrar, creation_date, expiration_date, updated_date,
        name_servers, status, emails, error

    `error` is None on success, or a short human-readable string if
    the lookup failed (rate-limited registrar, no WHOIS server,
    privacy-redacted record, network timeout, etc).
    """
    result: Dict[str, Any] = {
        "registrar": None,
        "creation_date": None,
        "expiration_date": None,
        "updated_date": None,
        "name_servers": None,
        "status": None,
        "emails": None,
        "error": None,
    }

    try:
        import whois  # python-whois

        record = whois.whois(domain)

        # python-whois returns an object where missing fields are None
        # rather than raising, but some registrars return an almost
        # empty record (privacy protection) -- that's still a success,
        # just with mostly-null data, so we don't treat it as an error.
        result["registrar"] = _first_or_none(getattr(record, "registrar", None))
        result["creation_date"] = _stringify_date(getattr(record, "creation_date", None))
        result["expiration_date"] = _stringify_date(getattr(record, "expiration_date", None))
        result["updated_date"] = _stringify_date(getattr(record, "updated_date", None))

        name_servers = getattr(record, "name_servers", None)
        if isinstance(name_servers, list):
            result["name_servers"] = sorted({str(ns).lower() for ns in name_servers if ns})
        elif name_servers:
            result["name_servers"] = [str(name_servers).lower()]

        status = getattr(record, "status", None)
        result["status"] = status if isinstance(status, list) else ([status] if status else None)

        emails = getattr(record, "emails", None)
        result["emails"] = emails if isinstance(emails, list) else ([emails] if emails else None)

        if not any([result["registrar"], result["creation_date"], result["name_servers"]]):
            result["error"] = (
                "WHOIS query returned no usable data (registrar likely "
                "redacts records or blocks automated queries)."
            )

    except Exception as exc:  # noqa: BLE001 - recon tool must never crash
        result["error"] = f"WHOIS lookup failed: {exc}"

    return result

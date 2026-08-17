"""
dns_records.py
----------------
Responsibility: Resolve common DNS record types for a target domain.

Uses dnspython to query a domain's authoritative/recursive DNS answer
for each record type we care about during recon (A, AAAA, MX, NS, TXT,
CNAME). Each record type is queried independently so that one missing
record type (e.g. no AAAA / no IPv6) never blocks the others.
"""

from __future__ import annotations
from typing import Dict, List

import dns.resolver

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]


def _query_record(domain: str, record_type: str, timeout: float = 5.0) -> List[str]:
    """Query a single record type. Returns a list of string answers,
    or an empty list if the record doesn't exist / times out."""
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = timeout
        resolver.lifetime = timeout
        answers = resolver.resolve(domain, record_type)
        return [str(rdata).strip().strip('"') for rdata in answers]
    except dns.resolver.NoAnswer:
        return []
    except dns.resolver.NXDOMAIN:
        return []
    except Exception:
        # Any other resolver error (timeout, no nameservers reachable,
        # SERVFAIL, etc) -- treat as "no data" rather than crash.
        return []


def get_dns_records(domain: str) -> Dict[str, object]:
    """
    Resolve A, AAAA, MX, NS, TXT, CNAME records for `domain`.

    Returns:
        {
            "records": {"A": [...], "AAAA": [...], ...},
            "error": None | str
        }
    `error` is only set if EVERY record type failed to resolve, which
    usually indicates the domain doesn't exist or DNS is unreachable
    from this network.
    """
    records: Dict[str, List[str]] = {}
    for rtype in RECORD_TYPES:
        records[rtype] = _query_record(domain, rtype)

    error = None
    if not any(records.values()):
        error = (
            "No DNS records resolved for any queried type. The domain "
            "may not exist, or DNS resolution is blocked on this network."
        )

    return {"records": records, "error": error}

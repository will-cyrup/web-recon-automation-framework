"""
ssl_info.py
----------------
Responsibility: Connect on port 443 and pull the presented TLS
certificate's metadata -- issuer, subject, validity window, and
days remaining until expiry. This is a certificate CHECK, not a
vulnerability scan: we are not testing cipher strength, protocol
downgrade, or known CVEs, only reading what the server presents.
"""

from __future__ import annotations
from typing import Dict, Any
import socket
import ssl
import datetime

CERT_DATE_FMT = "%b %d %H:%M:%S %Y %Z"
CONNECT_TIMEOUT = 6


def _name_dict_to_str(name_tuple) -> str:
    """ssl module returns issuer/subject as a tuple of tuples of
    ((key, value),). Flatten to a readable 'CN=..., O=...' string."""
    parts = []
    for rdn in name_tuple:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def get_ssl_info(domain: str, port: int = 443) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "issuer": None,
        "subject": None,
        "valid_from": None,
        "valid_until": None,
        "days_until_expiry": None,
        "san": None,
        "error": None,
    }

    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, port), timeout=CONNECT_TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as tls_sock:
                cert = tls_sock.getpeercert()

        result["issuer"] = _name_dict_to_str(cert.get("issuer", ()))
        result["subject"] = _name_dict_to_str(cert.get("subject", ()))

        not_before = cert.get("notBefore")
        not_after = cert.get("notAfter")
        result["valid_from"] = not_before
        result["valid_until"] = not_after

        if not_after:
            expiry_dt = datetime.datetime.strptime(not_after, CERT_DATE_FMT)
            expiry_dt = expiry_dt.replace(tzinfo=datetime.timezone.utc)
            days_left = (expiry_dt - datetime.datetime.now(datetime.timezone.utc)).days
            result["days_until_expiry"] = days_left

        san = cert.get("subjectAltName", ())
        result["san"] = [value for (_type, value) in san] if san else None

    except ssl.SSLCertVerificationError as exc:
        result["error"] = f"Certificate verification failed: {exc}"
    except (socket.timeout, socket.gaierror, ConnectionRefusedError) as exc:
        result["error"] = f"Could not establish TLS connection: {exc}"
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"SSL/TLS lookup failed: {exc}"

    return result

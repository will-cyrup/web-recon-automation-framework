#!/usr/bin/env python3
"""
main.py
----------------
Entry point for the Web Recon Automation Framework.

Responsibility: parse the target from CLI args or an interactive
prompt, run every collection module against it (catching per-module
failures so one dead module never kills the run), then hand the
combined dict to report_generator.

Usage:
    python3 main.py example.com
    python3 main.py https://example.com
    python3 main.py                # will prompt interactively

Only scan domains you own or are explicitly authorized to test.
"""

from __future__ import annotations
import argparse
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse

from utils.logger import get_logger
from modules.whois_lookup import get_whois_info
from modules.dns_records import get_dns_records
from modules.ip_geolocation import get_ip_and_geolocation
from modules.http_headers import get_http_headers
from modules.ssl_info import get_ssl_info
from modules.robots_sitemap import get_robots_and_sitemap
from modules.security_headers import analyze_security_headers
from report_generator import save_reports

logger = get_logger()

AUTHORIZATION_NOTICE = (
    "\nThis tool performs live network queries against the target you "
    "specify. Only run it against domains you own or are explicitly "
    "authorized to test.\n"
)


def normalize_domain(raw_input: str) -> str:
    """Accepts either a bare domain ('example.com') or a full URL
    ('https://example.com/path') and returns just the hostname."""
    raw_input = raw_input.strip()
    if "://" not in raw_input:
        raw_input = f"//{raw_input}"
    parsed = urlparse(raw_input, scheme="https")
    hostname = parsed.hostname or raw_input.strip("/")
    return hostname.lower()


def confirm_authorization() -> bool:
    print(AUTHORIZATION_NOTICE)
    answer = input("Do you own or have explicit authorization to scan this target? [y/N]: ")
    return answer.strip().lower() in ("y", "yes")


def run_recon(domain: str) -> dict:
    logger.info(f"Starting reconnaissance against: {domain}")
    data = {
        "domain": domain,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
    }

    logger.info("Running WHOIS lookup...")
    data["whois"] = get_whois_info(domain)
    if data["whois"].get("error"):
        logger.warning(f"WHOIS module: {data['whois']['error']}")

    logger.info("Resolving DNS records...")
    data["dns"] = get_dns_records(domain)
    if data["dns"].get("error"):
        logger.warning(f"DNS module: {data['dns']['error']}")

    logger.info("Resolving IP address & geolocation...")
    data["ip_geolocation"] = get_ip_and_geolocation(domain)
    if data["ip_geolocation"].get("error"):
        logger.warning(f"IP/Geo module: {data['ip_geolocation']['error']}")

    logger.info("Fetching HTTP response headers...")
    data["http_headers"] = get_http_headers(domain)
    if data["http_headers"].get("error"):
        logger.warning(f"HTTP headers module: {data['http_headers']['error']}")

    logger.info("Fetching SSL/TLS certificate details...")
    data["ssl_info"] = get_ssl_info(domain)
    if data["ssl_info"].get("error"):
        logger.warning(f"SSL module: {data['ssl_info']['error']}")

    logger.info("Fetching robots.txt and sitemap.xml...")
    scheme = data["http_headers"].get("scheme_used") or "https"
    data["robots_sitemap"] = get_robots_and_sitemap(domain, scheme=scheme)

    logger.info("Analyzing security headers...")
    data["security_analysis"] = analyze_security_headers(data["http_headers"].get("headers", {}))

    logger.info("Reconnaissance data collection complete.")
    return data


def main():
    parser = argparse.ArgumentParser(
        description="Web Recon Automation Framework — passive OSINT recon report generator."
    )
    parser.add_argument(
        "target", nargs="?", default=None, help="Target domain or URL (e.g. example.com)"
    )
    parser.add_argument(
        "-o", "--output", default="reports", help="Output directory for the report (default: reports/)"
    )
    parser.add_argument(
        "--yes", action="store_true",
        help="Skip the interactive authorization confirmation prompt (for scripted/CI use)."
    )
    args = parser.parse_args()

    raw_target = args.target or input("Enter target domain or URL: ")
    domain = normalize_domain(raw_target)

    if not domain:
        logger.error("Could not parse a valid domain from the input provided.")
        sys.exit(1)

    if not args.yes:
        if not confirm_authorization():
            logger.error("Authorization not confirmed. Exiting without scanning.")
            sys.exit(1)

    data = run_recon(domain)
    paths = save_reports(data, output_dir=args.output)

    print("\nReconnaissance complete.")
    print(f"  Markdown report: {paths['markdown']}")
    print(f"  HTML report:     {paths['html']}")


if __name__ == "__main__":
    main()

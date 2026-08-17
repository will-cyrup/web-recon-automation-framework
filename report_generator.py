"""
report_generator.py
----------------
Responsibility: Turn the collected recon data dict into a polished,
client-readable Markdown report AND a styled HTML version. This module
knows nothing about *how* the data was collected -- it only formats
whatever dict it's handed. That separation means the collection layer
and the presentation layer can change independently.
"""

from __future__ import annotations
from typing import Dict, Any
from datetime import datetime, timezone
from pathlib import Path
import html as html_lib


def _fmt(value: Any, fallback: str = "Not available") -> str:
    if value is None or value == "" or value == []:
        return fallback
    if isinstance(value, list):
        return ", ".join(str(v) for v in value)
    return str(value)


def _severity_badge(count_missing: int) -> str:
    if count_missing == 0:
        return "GOOD"
    if count_missing <= 2:
        return "MODERATE"
    return "NEEDS ATTENTION"


def build_markdown_report(data: Dict[str, Any]) -> str:
    domain = data["domain"]
    generated_at = data["generated_at"]

    whois = data["whois"]
    dns = data["dns"]["records"]
    dns_error = data["dns"]["error"]
    ip_geo = data["ip_geolocation"]
    http = data["http_headers"]
    ssl_info = data["ssl_info"]
    robots_sitemap = data["robots_sitemap"]
    sec = data["security_analysis"]

    md = []
    md.append(f"# Reconnaissance Report — {domain}")
    md.append("")
    md.append(f"*Generated: {generated_at}*  ")
    md.append("*Tool: Web Recon Automation Framework v1.0*  ")
    md.append(
        "*Scope: Passive / publicly available OSINT only. No exploitation, "
        "no authentication bypass attempts, no intrusive scanning performed.*"
    )
    md.append("")
    md.append("---")
    md.append("")

    # --- Executive Summary -------------------------------------------
    missing_count = len(sec["missing"]) if sec else 0
    md.append("## 1. Executive Summary")
    md.append("")
    md.append(
        f"- **Target:** `{domain}`\n"
        f"- **Resolved IP:** `{_fmt(ip_geo.get('ip_address'))}`\n"
        f"- **HTTPS reachable:** {'Yes' if http.get('scheme_used') == 'https' else 'No / fallback to HTTP'}\n"
        f"- **Security header posture:** {_severity_badge(missing_count)} "
        f"({missing_count} of {len(sec['missing']) + len(sec['present'])} recommended headers missing)\n"
        f"- **TLS certificate status:** "
        + (
            f"Valid, expires in {ssl_info.get('days_until_expiry')} days"
            if ssl_info.get("days_until_expiry") is not None
            else "Unavailable"
        )
    )
    md.append("")
    md.append("---")
    md.append("")

    # --- WHOIS ---------------------------------------------------------
    md.append("## 2. WHOIS Registration Information")
    md.append("")
    if whois.get("error"):
        md.append(f"> ⚠ {whois['error']}")
    else:
        md.append(f"- **Registrar:** {_fmt(whois.get('registrar'))}")
        md.append(f"- **Creation Date:** {_fmt(whois.get('creation_date'))}")
        md.append(f"- **Expiration Date:** {_fmt(whois.get('expiration_date'))}")
        md.append(f"- **Last Updated:** {_fmt(whois.get('updated_date'))}")
        md.append(f"- **Name Servers:** {_fmt(whois.get('name_servers'))}")
        md.append(f"- **Domain Status:** {_fmt(whois.get('status'))}")
    md.append("")

    # --- DNS -------------------------------------------------------------
    md.append("## 3. DNS Records")
    md.append("")
    if dns_error:
        md.append(f"> ⚠ {dns_error}")
    else:
        md.append("| Type | Values |")
        md.append("|------|--------|")
        for rtype, values in dns.items():
            md.append(f"| {rtype} | {_fmt(values, 'None found')} |")
    md.append("")

    # --- IP / Geolocation --------------------------------------------
    md.append("## 4. IP Address & Geolocation")
    md.append("")
    if ip_geo.get("error"):
        md.append(f"> ⚠ {ip_geo['error']}")
    else:
        md.append(f"- **IP Address:** {_fmt(ip_geo.get('ip_address'))}")
        geo = ip_geo.get("geolocation")
        if geo:
            md.append(f"- **Country:** {_fmt(geo.get('country'))}")
            md.append(f"- **Region/City:** {_fmt(geo.get('region'))} / {_fmt(geo.get('city'))}")
            md.append(f"- **ISP / Org:** {_fmt(geo.get('isp'))} / {_fmt(geo.get('org'))}")
            md.append(f"- **AS Number:** {_fmt(geo.get('as'))}")
            md.append(
                "\n*Note: Geolocation reflects the hosting provider's IP allocation, "
                "not a verified physical address.*"
            )
        else:
            md.append("- **Geolocation:** Not available (lookup unreachable or rate-limited)")
    md.append("")

    # --- HTTP Headers --------------------------------------------------
    md.append("## 5. HTTP Response Headers")
    md.append("")
    if http.get("error"):
        md.append(f"> ⚠ {http['error']}")
    else:
        md.append(f"- **Final URL:** {_fmt(http.get('final_url'))}")
        md.append(f"- **Status Code:** {_fmt(http.get('status_code'))}")
        md.append(f"- **Scheme Used:** {_fmt(http.get('scheme_used'))}")
        md.append("")
        md.append("<details><summary>Full raw headers</summary>")
        md.append("")
        md.append("```")
        for k, v in http.get("headers", {}).items():
            md.append(f"{k}: {v}")
        md.append("```")
        md.append("</details>")
    md.append("")

    # --- SSL/TLS ---------------------------------------------------------
    md.append("## 6. SSL/TLS Certificate")
    md.append("")
    if ssl_info.get("error"):
        md.append(f"> ⚠ {ssl_info['error']}")
    else:
        md.append(f"- **Subject:** {_fmt(ssl_info.get('subject'))}")
        md.append(f"- **Issuer:** {_fmt(ssl_info.get('issuer'))}")
        md.append(f"- **Valid From:** {_fmt(ssl_info.get('valid_from'))}")
        md.append(f"- **Valid Until:** {_fmt(ssl_info.get('valid_until'))}")
        days = ssl_info.get("days_until_expiry")
        if days is not None:
            flag = " ⚠ EXPIRING SOON" if days < 30 else ""
            md.append(f"- **Days Until Expiry:** {days}{flag}")
        md.append(f"- **Subject Alternative Names:** {_fmt(ssl_info.get('san'))}")
    md.append("")

    # --- robots.txt / sitemap.xml ---------------------------------------
    md.append("## 7. robots.txt & sitemap.xml")
    md.append("")
    robots = robots_sitemap["robots_txt"]
    sitemap = robots_sitemap["sitemap_xml"]

    md.append("### robots.txt")
    if robots.get("found"):
        snippet = robots["content"]
        md.append("```")
        md.append(snippet.strip())
        if robots.get("truncated"):
            md.append("...[truncated]...")
        md.append("```")
    else:
        md.append(f"- Not found or inaccessible (status: {_fmt(robots.get('status_code'))}).")
    md.append("")

    md.append("### sitemap.xml")
    if sitemap.get("found"):
        snippet = sitemap["content"]
        md.append("```xml")
        md.append(snippet.strip())
        if sitemap.get("truncated"):
            md.append("...[truncated]...")
        md.append("```")
    else:
        md.append(f"- Not found or inaccessible (status: {_fmt(sitemap.get('status_code'))}).")

    declared = robots_sitemap.get("declared_sitemaps")
    if declared:
        md.append("")
        md.append(f"**Sitemap(s) declared in robots.txt:** {_fmt(declared)}")
    md.append("")

    # --- Security Observations -----------------------------------------
    md.append("## 8. Security Observations")
    md.append("")
    md.append(
        "The following is a passive review of HTTP security headers against "
        "the OWASP Secure Headers Project recommendations. This is **not** a "
        "vulnerability scan or penetration test finding — it flags the "
        "*absence* of defense-in-depth headers, not confirmed exploitability."
    )
    md.append("")

    if sec["missing"]:
        md.append("### Missing Recommended Headers")
        md.append("")
        md.append("| Header | Risk if Missing |")
        md.append("|--------|------------------|")
        for item in sec["missing"]:
            md.append(f"| `{item['header']}` | {item['risk']} |")
        md.append("")
    else:
        md.append("### Missing Recommended Headers")
        md.append("")
        md.append("None — all checked security headers are present. ✅")
        md.append("")

    if sec["present"]:
        md.append(f"**Headers correctly configured:** {_fmt(sec['present'])}")
        md.append("")

    if sec["banner_exposure"]:
        md.append("### Server / Technology Banner Exposure")
        md.append("")
        for item in sec["banner_exposure"]:
            md.append(f"- `{item['header']}: {item['value']}`")
        md.append(
            "\n*Exposing exact server/framework versions gives an attacker a "
            "head start narrowing down known CVEs for that specific version.*"
        )
        md.append("")
    else:
        md.append("### Server / Technology Banner Exposure")
        md.append("")
        md.append("No obvious version-revealing banner headers detected. ✅")
        md.append("")

    md.append("---")
    md.append("")
    md.append(
        "*This report was generated automatically using only publicly "
        "available information (WHOIS, DNS, HTTP, and TLS data). It is "
        "intended as a pre-engagement reconnaissance summary and should be "
        "reviewed by a qualified analyst before any further testing.*"
    )

    return "\n".join(md)


def build_html_report(data: Dict[str, Any], markdown_body: str) -> str:
    """
    Wraps a simple styled HTML shell around the markdown content.
    We render a lightweight manual markdown->HTML conversion for the
    subset of syntax we actually use (headings, tables, code blocks,
    lists, bold, details/summary) rather than pulling in a full
    markdown dependency, since our own generator fully controls the
    input syntax.
    """
    import re

    domain = html_lib.escape(data["domain"])
    body = markdown_body

    # Code blocks first (so their contents aren't touched by other rules)
    def code_block_sub(match):
        content = html_lib.escape(match.group(2))
        return f"<pre><code>{content}</code></pre>"

    body = re.sub(r"```(\w*)\n(.*?)```", code_block_sub, body, flags=re.DOTALL)

    lines = body.split("\n")
    html_lines = []
    in_table = False
    for line in lines:
        stripped = line.strip()

        if stripped.startswith("# "):
            html_lines.append(f"<h1>{html_lib.escape(stripped[2:])}</h1>")
        elif stripped.startswith("## "):
            html_lines.append(f"<h2>{html_lib.escape(stripped[3:])}</h2>")
        elif stripped.startswith("### "):
            html_lines.append(f"<h3>{html_lib.escape(stripped[4:])}</h3>")
        elif stripped.startswith("|"):
            cells = [c.strip() for c in stripped.strip("|").split("|")]
            if all(re.fullmatch(r"-+", c) for c in cells):
                continue  # markdown header separator row
            tag = "th" if not in_table else "td"
            if not in_table:
                html_lines.append("<table>")
                in_table = True
            row_html = "".join(f"<{tag}>{c}</{tag}>" for c in cells)
            html_lines.append(f"<tr>{row_html}</tr>")
            if tag == "th":
                pass
            continue
        elif stripped == "---":
            if in_table:
                html_lines.append("</table>")
                in_table = False
            html_lines.append("<hr/>")
        elif stripped.startswith("- "):
            html_lines.append(f"<li>{stripped[2:]}</li>")
        elif stripped.startswith("<pre>") or stripped.startswith("<details") or stripped.startswith("</details>") or stripped.startswith("<code") or stripped == "":
            if in_table:
                html_lines.append("</table>")
                in_table = False
            html_lines.append(line)
        else:
            if in_table:
                html_lines.append("</table>")
                in_table = False
            if stripped.startswith("*") and stripped.endswith("*") and len(stripped) > 1:
                html_lines.append(f"<p><em>{html_lib.escape(stripped.strip('*'))}</em></p>")
            else:
                html_lines.append(f"<p>{line}</p>")

    if in_table:
        html_lines.append("</table>")

    body_html = "\n".join(html_lines)
    # Bold: **text**
    body_html = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", body_html)
    # Inline code: `text`
    body_html = re.sub(r"`([^`]+)`", r"<code>\1</code>", body_html)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Recon Report — {domain}</title>
<style>
  :root {{
    --bg: #0b0f14; --panel: #121821; --border: #26313d;
    --text: #e6edf3; --muted: #93a1ad; --accent: #4fb3ff;
    --warn: #ffb454; --good: #57d38c;
  }}
  body {{
    background: var(--bg); color: var(--text);
    font-family: -apple-system, "Segoe UI", Helvetica, Arial, sans-serif;
    line-height: 1.6; margin: 0; padding: 0;
  }}
  .wrap {{ max-width: 880px; margin: 0 auto; padding: 40px 24px 80px; }}
  h1 {{ font-size: 1.9rem; border-bottom: 2px solid var(--accent); padding-bottom: 12px; }}
  h2 {{ font-size: 1.3rem; margin-top: 2.2rem; color: var(--accent); }}
  h3 {{ font-size: 1.05rem; margin-top: 1.4rem; color: var(--muted); }}
  p {{ color: var(--text); margin: 0.35rem 0; }}
  li {{ margin-left: 1.2rem; color: var(--text); }}
  table {{ border-collapse: collapse; width: 100%; margin: 0.8rem 0; }}
  th, td {{ border: 1px solid var(--border); padding: 8px 12px; text-align: left; font-size: 0.92rem; }}
  th {{ background: var(--panel); color: var(--accent); }}
  tr:nth-child(even) td {{ background: rgba(255,255,255,0.02); }}
  pre {{ background: var(--panel); border: 1px solid var(--border); padding: 14px;
         border-radius: 6px; overflow-x: auto; font-size: 0.85rem; }}
  code {{ background: var(--panel); padding: 2px 5px; border-radius: 4px; font-size: 0.85rem; }}
  hr {{ border: none; border-top: 1px solid var(--border); margin: 1.6rem 0; }}
  em {{ color: var(--muted); }}
  details summary {{ cursor: pointer; color: var(--accent); margin: 0.5rem 0; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 10px; font-size: 0.8rem; }}
</style>
</head>
<body>
<div class="wrap">
{body_html}
</div>
</body>
</html>"""


def save_reports(data: Dict[str, Any], output_dir: str = "reports") -> Dict[str, str]:
    """Generates and writes both .md and .html reports to disk.
    Returns the file paths written."""
    Path(output_dir).mkdir(parents=True, exist_ok=True)

    safe_domain = data["domain"].replace(":", "_").replace("/", "_")
    md_content = build_markdown_report(data)
    html_content = build_html_report(data, md_content)

    md_path = Path(output_dir) / f"{safe_domain}_recon_report.md"
    html_path = Path(output_dir) / f"{safe_domain}_recon_report.html"

    md_path.write_text(md_content, encoding="utf-8")
    html_path.write_text(html_content, encoding="utf-8")

    return {"markdown": str(md_path), "html": str(html_path)}

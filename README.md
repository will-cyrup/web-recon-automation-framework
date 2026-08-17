# Web Recon Automation Framework

A command-line tool that runs the passive reconnaissance checks a
pentester/red teamer would normally run manually before an engagement —
WHOIS, DNS, IP/geolocation, HTTP headers, TLS certificate details,
robots.txt/sitemap.xml, and a basic security-header review — and
compiles all of it into a single, client-readable report (Markdown +
HTML).

> ⚠️ **Authorization notice**
> This tool sends live queries to whatever target you give it (DNS
> lookups, HTTP requests, TLS handshakes). Only run it against domains
> you **own or have explicit written authorization to test**. Running
> recon against a domain you don't control, even passively, can violate
> terms of service or computer-misuse law depending on jurisdiction.
> The tool asks you to confirm authorization interactively before every
> scan unless you pass `--yes`.

---

## 1. What it does

Given a domain (or full URL), the tool collects, module by module:

| Module | File | What it collects |
|---|---|---|
| WHOIS | `modules/whois_lookup.py` | Registrar, creation/expiry/updated dates, name servers, domain status |
| DNS Records | `modules/dns_records.py` | A, AAAA, MX, NS, TXT, CNAME |
| IP & Geolocation | `modules/ip_geolocation.py` | Resolved IP, best-effort ISP/country/city via ip-api.com |
| HTTP Headers | `modules/http_headers.py` | Full raw response headers, final URL, status code |
| SSL/TLS Info | `modules/ssl_info.py` | Certificate issuer, subject, validity window, days-to-expiry, SANs |
| robots.txt / sitemap.xml | `modules/robots_sitemap.py` | Raw content + sitemap URLs declared inside robots.txt |
| Security Header Analysis | `modules/security_headers.py` | Flags missing HSTS/CSP/X-Frame-Options/etc. and exposed server banners |

`report_generator.py` turns the combined dict into a Markdown report and
a styled dark-mode HTML report. `main.py` is the CLI entry point that
wires everything together. `utils/logger.py` is a shared logger so
every module logs consistently to console + a run log file instead of
scattering `print()` calls everywhere.

## 2. How to run it

```bash
# install dependencies
pip install -r requirements.txt

# interactive (prompts for target + authorization confirmation)
python3 main.py

# direct CLI usage
python3 main.py example.com

# full URL is also accepted — only the hostname is used
python3 main.py https://example.com/some/path

# custom output directory
python3 main.py example.com -o my_reports

# skip the interactive authorization prompt (e.g. CI / scripted use —
# you are still responsible for only pointing this at authorized targets)
python3 main.py example.com --yes
```

Output: `<domain>_recon_report.md` and `<domain>_recon_report.html` in
the output directory (default `reports/`), plus a `logs/recon_run.log`
file capturing every step of the run, including any module-level
failures.

## 3. Dependencies

- [`python-whois`](https://pypi.org/project/python-whois/) — WHOIS client
- [`dnspython`](https://pypi.org/project/dnspython/) — DNS record resolution
- [`requests`](https://pypi.org/project/requests/) — HTTP requests
- Python standard library: `socket`, `ssl` (TLS certificate retrieval), `argparse`, `logging`
- [ip-api.com](https://ip-api.com/) free JSON endpoint — best-effort IP geolocation (no API key, but rate-limited; failures here are silently tolerated since geolocation is a "nice to have", not a core recon fact)

## 4. Architecture note — why it's structured this way

**One module, one data source.** Every recon technique (WHOIS, DNS, HTTP,
TLS, robots.txt) lives in its own file with a single public function
that takes a domain and returns a plain dict. None of them import each
other, none of them know the report format exists. That means:

- A module can be tested, debugged, or replaced in isolation — e.g.
  swapping the WHOIS library later doesn't touch DNS, HTTP, or the
  report code at all.
- `security_headers.py` is deliberately a **pure function** with no
  network code — it only interprets a headers dict that
  `http_headers.py` already fetched. That separation means the
  "fetch" step and the "analyze" step can be unit-tested independently,
  and the analysis logic could be re-run later against headers saved
  from a different source (a HAR file, a proxy log) without touching
  network code at all.
- `report_generator.py` only ever consumes the final combined dict.
  It has zero knowledge of *how* the data was collected, so the report
  layout can be redesigned without touching any collection module.

**Fail loud in the log, fail soft in the run.** Every module catches
its own exceptions and returns `{"error": "..."}` inside its result
dict instead of raising. `main.py` logs a warning per failed module and
keeps going — a dead WHOIS server or a domain that blocks port 443
should degrade the *report*, not crash the *tool*. This mirrors how a
real recon tool must behave: you're often running it against dozens of
targets unattended, and one unreachable target can't be allowed to
halt the batch.

**The CLI stays thin.** `main.py` does orchestration only: parse input,
call each module in a fixed order, hand the result to the report
generator, print the output paths. There's no business logic in it —
that keeps the entry point readable as a checklist of "what recon
looks like," which was the actual point of the exercise.

## 5. Limitations

- **WHOIS is inherently unreliable to automate.** Many registrars
  rate-limit or block automated WHOIS queries, and GDPR-driven privacy
  redaction means many `.com`/`.net`/ccTLD records now return mostly
  empty data even when the domain is fully live. The tool treats a
  WHOIS failure as a soft warning, not a fatal error.
- **Geolocation is coarse and best-effort.** It identifies the hosting
  provider's IP allocation (e.g. "AWS us-east-1"), not a verified
  physical location, and the free lookup API has no SLA — if it's
  unreachable or rate-limited, the report simply omits that section.
- **The security header check is a checklist, not a scanner.** It
  flags the *absence* of well-known protective headers (per the OWASP
  Secure Headers Project) — it does not attempt to confirm whether a
  missing header is actually exploitable, and it makes no attempt at
  active testing (no injected payloads, no auth bypass attempts, no
  port scanning).
- **No JavaScript rendering.** The HTTP headers module makes a single
  raw GET request; it doesn't execute client-side JS, so headers/behavior
  added dynamically by client-side code won't be reflected.


## 6. Sample Output

A sample reconnaissance report generated against `cyrup.co.zw` is included with this submission in both Markdown and HTML formats.

The target domain is owned and controlled by the author of this project and was therefore used as an authorised target for demonstrating the framework.

The framework was executed locally using:

python main.py cyrup.co.zw --yes

The generated reports are:

- `cyrup.co.zw_recon_report.md`
- `cyrup.co.zw_recon_report.html`

At the time of reconnaissance, the web hosting associated with the domain was intentionally suspended while the Cyrup website was under development. The HTTP results therefore reflect the genuine state of the domain at the time of collection rather than a framework failure.

The sample demonstrates the framework's ability to continue collecting available reconnaissance information even when individual services or data sources are unavailable. For example, the WHOIS lookup returned no output, but DNS resolution, IP geolocation, HTTP header collection, TLS certificate inspection, robots.txt/sitemap retrieval, security-header analysis, and report generation continued successfully.

All reconnaissance performed by this framework is passive and limited to publicly available information. No exploitation, authentication bypass, vulnerability exploitation, credential testing, or intrusive scanning is performed.

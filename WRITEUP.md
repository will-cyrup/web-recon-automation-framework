# Write-up: Building the Web Recon Automation Framework

## What was hardest to build

**Making failure the normal case, not the exception.** The first draft
of this tool called each module and let exceptions propagate — which
meant a single unreachable WHOIS server or a domain that blocks ICMP/TLS
on a given network would kill the entire run before the HTTP or DNS
modules ever got a chance. Recon targets are messy in practice: some
domains have privacy-redacted WHOIS records, some block port 43
entirely, some have no AAAA record, some reject requests without a
"normal" User-Agent. Every module had to be rewritten so it returns a
structured `{"error": "..."}` result instead of raising, and `main.py`
had to be rewritten to log-and-continue rather than stop on the first
failure. That reshaping — from "assume success, handle errors as an
afterthought" to "assume partial failure is normal, success is the
happy path" — took more iteration than any individual module's logic.

**Getting TLS certificate parsing right without a scanning library.**
`ssl.getpeercert()` returns issuer/subject as nested tuples-of-tuples
rather than a flat dict, and the expiry date comes back as a string in
a specific, slightly unusual format (`'Aug  8 01:54:34 2026 GMT'`, with
a double space before single-digit days) that has to be parsed with an
exact `strptime` format string. Getting "days until expiry" to compute
correctly meant handling timezone-aware datetimes carefully, since a
naive vs. aware datetime comparison throws instead of just being wrong,
which is a subtler failure mode to catch in testing than an outright
crash.

**Deciding where the line is between "recon" and "scanning."** The
security-header module was the easiest to over-build: it's tempting to
also try weak-cipher detection, direct vulnerability probing, or
crawling links found in the sitemap. Keeping it a strictly passive
checklist against headers that were already fetched by one normal page
load — no extra requests, no active probing — was a deliberate scope
decision, not a technical limitation.

## What I learned about recon while building it

- **Most useful recon signal isn't hidden — it's just scattered across
  a dozen different protocols and formats.** WHOIS uses its own
  text-block format that varies by registrar, DNS answers come back as
  typed records, HTTP headers are a flat but inconsistent key-value
  bag, and TLS certificates use ASN.1-derived tuple structures. A huge
  fraction of "recon automation" work is really just *normalization*:
  turning five differently-shaped public data sources into one
  consistent shape you can reason about and report on.

- **robots.txt is a surprisingly good signal about what an org
  considers sensitive**, even though it's meant to guide search-engine
  crawlers, not to gate access. Disallowed paths often map directly to
  admin panels, staging directories, or internal tooling — not because
  they're protected, but because someone once wanted them out of Google.
  That's exactly the kind of "public but overlooked" data source that
  makes passive recon valuable before any active testing starts.

- **Missing security headers are a cheap, high-signal early indicator.**
  A site missing HSTS, CSP, and X-Frame-Options isn't necessarily
  vulnerable, but the *pattern* of missing headers correlates with an
  org that hasn't done a security header review recently — which is
  useful context to flag for a client before deeper testing, even
  though it's not itself a finding.

- **WHOIS privacy protection has quietly made "creation date" and
  "registrar" the most reliable fields left, and everything else
  (registrant name, email, phone) is now usually redacted by default.**
  Recon tooling built even five years ago probably over-relies on
  fields that are now empty for the large majority of domains.

- **The report is not a formality — it's the actual deliverable.** It
  was easy to think of the collection modules as "the project" and the
  report as an afterthought, but a pile of console-printed dicts isn't
  something you'd ever hand to a client. Writing the report generator
  forced decisions the collection code didn't: how to phrase a missing
  header's risk in one sentence, how to flag "expiring TLS cert" as a
  visible warning instead of just another table row, how to keep raw
  headers available (in a collapsible section) without letting them
  dominate the page. That's the part that actually makes this a
  *reconnaissance report* rather than a JSON dump.

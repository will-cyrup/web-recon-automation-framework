# Reconnaissance Report — github.com

*Generated: 2026-08-16 05:37 UTC*  
*Tool: Web Recon Automation Framework v1.0*  
*Scope: Passive / publicly available OSINT only. No exploitation, no authentication bypass attempts, no intrusive scanning performed.*

---

## 1. Executive Summary

- **Target:** `github.com`
- **Resolved IP:** `140.82.113.4`
- **HTTPS reachable:** Yes
- **Security header posture:** MODERATE (1 of 6 recommended headers missing)
- **TLS certificate status:** Valid, expires in 21 days

---

## 2. WHOIS Registration Information

> ⚠ WHOIS lookup failed: timed out

## 3. DNS Records

| Type | Values |
|------|--------|
| A | 140.82.114.4 |
| AAAA | None found |
| MX | 0 github-com.mail.protection.outlook.com. |
| NS | dns1.p08.nsone.net., ns-1707.awsdns-21.co.uk., dns2.p08.nsone.net., ns-421.awsdns-52.com., dns3.p08.nsone.net., ns-1283.awsdns-32.org., dns4.p08.nsone.net., ns-520.awsdns-01.net. |
| TXT | None found |
| CNAME | None found |

## 4. IP Address & Geolocation

- **IP Address:** 140.82.113.4
- **Geolocation:** Not available (lookup unreachable or rate-limited)

## 5. HTTP Response Headers

- **Final URL:** https://github.com/
- **Status Code:** 200
- **Scheme Used:** https

<details><summary>Full raw headers</summary>

```
date: Sun, 16 Aug 2026 05:37:45 GMT
content-type: text/html; charset=utf-8
content-language: en-US
vary: X-PJAX, X-PJAX-Container, Turbo-Visit, Turbo-Frame, X-Requested-With, X-GitHub-Client-Version, Accept-Language, Sec-Fetch-Site,Accept-Encoding, Accept, X-Requested-With
etag: W/"3c4bdb3d3a8b7c98eabbfe4fb5a6bc66"
cache-control: max-age=0, private, must-revalidate
strict-transport-security: max-age=31536000; includeSubdomains; preload
x-frame-options: deny
x-content-type-options: nosniff
x-xss-protection: 0
referrer-policy: origin-when-cross-origin, strict-origin-when-cross-origin
content-security-policy: default-src 'none'; base-uri 'self'; child-src github.githubassets.com github.com/assets-cdn/worker/ github.com/assets/ gist.github.com/assets-cdn/worker/; connect-src 'self' uploads.github.com www.githubstatus.com collector.github.com raw.githubusercontent.com api.github.com github-cloud.s3.amazonaws.com github-production-repository-file-5c1aeb.s3.amazonaws.com github-production-upload-manifest-file-7fdce7.s3.amazonaws.com github-production-user-asset-6210df.s3.amazonaws.com *.rel.tunnels.api.visualstudio.com wss://*.rel.tunnels.api.visualstudio.com github.githubassets.com objects-origin.githubusercontent.com copilot-proxy.githubusercontent.com proxy.individual.githubcopilot.com proxy.business.githubcopilot.com proxy.enterprise.githubcopilot.com *.actions.githubusercontent.com wss://*.actions.githubusercontent.com productionresultssa0.blob.core.windows.net productionresultssa1.blob.core.windows.net productionresultssa2.blob.core.windows.net productionresultssa3.blob.core.windows.net productionresultssa4.blob.core.windows.net productionresultssa5.blob.core.windows.net productionresultssa6.blob.core.windows.net productionresultssa7.blob.core.windows.net productionresultssa8.blob.core.windows.net productionresultssa9.blob.core.windows.net productionresultssa10.blob.core.windows.net productionresultssa11.blob.core.windows.net productionresultssa12.blob.core.windows.net productionresultssa13.blob.core.windows.net productionresultssa14.blob.core.windows.net productionresultssa15.blob.core.windows.net productionresultssa16.blob.core.windows.net productionresultssa17.blob.core.windows.net productionresultssa18.blob.core.windows.net productionresultssa19.blob.core.windows.net github-production-repository-image-32fea6.s3.amazonaws.com github-production-release-asset-2e65be.s3.amazonaws.com insights.github.com wss://alive.github.com wss://alive-staging.github.com api.githubcopilot.com api.individual.githubcopilot.com api.business.githubcopilot.com api.enterprise.githubcopilot.com wss://production-copilot-host.webpubsub.azure.com edge.fullstory.com rs.fullstory.com; font-src github.githubassets.com; form-action 'self' github.com gist.github.com copilot-workspace.githubnext.com objects-origin.githubusercontent.com; frame-ancestors 'none'; frame-src viewscreen.githubusercontent.com notebooks.githubusercontent.com www.youtube-nocookie.com; img-src 'self' data: blob: github.githubassets.com media.githubusercontent.com camo.githubusercontent.com identicons.github.com avatars.githubusercontent.com private-avatars.githubusercontent.com github-cloud.s3.amazonaws.com objects.githubusercontent.com release-assets.githubusercontent.com secured-user-images.githubusercontent.com user-images.githubusercontent.com private-user-images.githubusercontent.com opengraph.githubassets.com repository-images.githubusercontent.com marketplace-screenshots.githubusercontent.com copilotprodattachments.blob.core.windows.net/github-production-copilot-attachments/ github-production-user-asset-6210df.s3.amazonaws.com customer-stories-feed.github.com spotlights-feed.github.com explore-feed.github.com objects-origin.githubusercontent.com *.githubusercontent.com images.ctfassets.net/8aevphvgewt8/; manifest-src 'self'; media-src github.com user-images.githubusercontent.com secured-user-images.githubusercontent.com private-user-images.githubusercontent.com github-production-user-asset-6210df.s3.amazonaws.com gist.github.com github.githubassets.com assets.ctfassets.net/8aevphvgewt8/ videos.ctfassets.net/8aevphvgewt8/; script-src github.githubassets.com; style-src 'unsafe-inline' github.githubassets.com; upgrade-insecure-requests; worker-src github.githubassets.com github.com/assets-cdn/worker/ github.com/assets/ gist.github.com/assets-cdn/worker/
server: github.com
content-encoding: gzip
accept-ranges: bytes
set-cookie: _gh_sess=wg5sQD4Q4aG2IGt0GnIJmhvI19%2BmT9%2BLJkVHGYs%2BY9l9pgBc6%2FXE2tKL%2BXZRSNQlxHAAZbgjmfiiTvwSlmFKgcwuztAZ3itiNXM05AJpRRcKnWHyiPjuznSMYoK4XD2wW90Px9krFXLWazvNn17W1VrydnX1%2FS0%2F7Mmm8fspo0EgJAaSc%2FSRtIMJpZ4ZlRSssxEivCQWpDNwwUXqMvHdT2RaBmQIZkVpOtI92MrZiP5lWRWReoXRYC4%2BD2qBPKALqFo0Db%2BuvgemEvO6bMJ2Kg%3D%3D--BlQa7kr1GPLsei3a--vrXngbAYFxaV%2FJ%2BL2mc3%2FA%3D%3D; path=/; HttpOnly; secure; SameSite=Lax, _octo=GH1.1.1685662388.1786858665; expires=Mon, 16 Aug 2027 05:37:45 GMT; domain=.github.com; path=/; secure; SameSite=Lax, logged_in=no; expires=Mon, 16 Aug 2027 05:37:45 GMT; domain=.github.com; path=/; HttpOnly; secure; SameSite=Lax
x-github-request-id: C005:1F0E31:4A1380:5E8017:6A814CA5
x-github-edge-region: iad
transfer-encoding: chunked
```
</details>

## 6. SSL/TLS Certificate

- **Subject:** commonName=github.com
- **Issuer:** organizationName=Anthropic, commonName=Egress Gateway SDS Issuing CA (production)
- **Valid From:** Aug  8 01:54:34 2026 GMT
- **Valid Until:** Sep  7 01:55:34 2026 GMT
- **Days Until Expiry:** 21 ⚠ EXPIRING SOON
- **Subject Alternative Names:** github.com

## 7. robots.txt & sitemap.xml

### robots.txt
```
# If you would like to crawl GitHub contact us via https://support.github.com?tags=dotcom-robots
# We also provide an extensive API: https://docs.github.com
User-agent: bingbot
Disallow: /ekansa/Open-Context-Data
Disallow: /ekansa/opencontext-*
Disallow: /account-login
Disallow: */tarball/
Disallow: */zipball/
Disallow: /Explodingstuff/
Disallow: /copilot/
Disallow: /copilot/c/

User-agent: adidxbot
Disallow: /ekansa/Open-Context-Data
Disallow: /ekansa/opencontext-*
Disallow: /account-login
Disallow: */tarball/
Disallow: */zipball/
Disallow: /Explodingstuff/
Disallow: /copilot/
Disallow: /copilot/c/

User-agent: BingPreview
Disallow: /ekansa/Open-Context-Data
Disallow: /ekansa/opencontext-*
Disallow: /account-login
Disallow: */tarball/
Disallow: */zipball/
Disallow: /Explodingstuff/
Disallow: /copilot/
Disallow: /copilot/c/

User-agent: baidu
crawl-delay: 1


User-agent: *

Disallow: /*/*/pulse
Disallow: /*/*/projects
Disallow: /*/*/forks
Disallow: /*/*/issues/new
Disallow: /*/*/milestones/new
Disallow: /*/*/issues/search
Disallow: /*/*/commits/
Disallow: /*/*/branches
Disallow: /*/*/contributors
Disallow: /*/*/tags
Disallow: /*/*/stargazers
Disallow: /*/*/watchers
Disallow: /*/*/network
Disallow: /*/*/graphs
Disallow: /*/*/compare

Disallow: /*/tree/
Disallow: /gist/
Disallow: /*/download
Disallow: /*/revisions
Disallow: /*/commits/*?author
Disallow: /*/commits/*?path
Disallow: /*/comments
Disallow: /*/archive/
Disallow: /*/blame/
Disallow: /*/raw/
Disallow: /*/cache/
Disallow: /.git/
Disallow: */.git/
Disallow: /*.git$
Disallow: /search/advanced
Disallow: /search$
Disallow: /*q=
Disallow: /*.atom$

Disallow: /ekansa/Open-Context-Data
Disallow: /ekansa/opencontext-*
Disallow: */tarball/
Disallow: */zipball/

Disallow: /*source=*
Disallow: /*ref_cta=*
Disallow: /*plan=*
Disallow: /*return_to=*
Disallow: /*ref_loc=*
Disallow: /*setup_organization=*
Disallow: /*source_repo=*
Disallow: /*ref_page=*
Disallow: /*source=*
Disallow: /*referrer=*
Disallow: /*report=*
Disallow: /*author=*
Disallow: /*since=*
Disallow: /*until=*
Disallow: /*commits?author=*
Disallow: /*report-abuse?report=*
Disallow: /*tab=*
Allow: /*?tab=achievements&achievement=*

Disallow: /account-login
Disallow: /Explodingstuff/

Disallow: /copilot/
Disallow: /copilot/c/
```

### sitemap.xml
- Not found or inaccessible (status: 406).

## 8. Security Observations

The following is a passive review of HTTP security headers against the OWASP Secure Headers Project recommendations. This is **not** a vulnerability scan or penetration test finding — it flags the *absence* of defense-in-depth headers, not confirmed exploitability.

### Missing Recommended Headers

| Header | Risk if Missing |
|--------|------------------|
| `Permissions-Policy` | Without this, the site does not explicitly restrict browser features (camera, geolocation, etc) for embedded/third-party content. |

**Headers correctly configured:** Strict-Transport-Security, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy

### Server / Technology Banner Exposure

- `Server: github.com`

*Exposing exact server/framework versions gives an attacker a head start narrowing down known CVEs for that specific version.*

---

*This report was generated automatically using only publicly available information (WHOIS, DNS, HTTP, and TLS data). It is intended as a pre-engagement reconnaissance summary and should be reviewed by a qualified analyst before any further testing.*
# VulnRadar: Automated Vulnerability Assessment

**Course:** CSC-357 Penetration Testing  
**Institution:** Namal University, Mianwali  
**Group members:** Rayan Badar and Usman Ghani  
**Project:** Project 7 — VulnRadar  
**Implementation status:** Working local prototype with a loopback-only synthetic lab, scan history, printable reports, and baseline comparison.

## Abstract

VulnRadar is a web application for a focused, evidence-led review of common web server security settings. It combines original checks inspired by selected Nuclei and Nikto workflows. The React interface submits an authorized URL to a FastAPI service. The service validates scope, makes a bounded set of read-only HTTP requests, classifies observed indicators, stores results in SQLite, and provides a printable HTML report. Checks cover selected response headers, cookies, version-bearing server banners, HTTPS mixed content, and a short fixed list of potentially exposed paths. This project is educational and does not claim to replace a full vulnerability scanner.

## Problem statement and objectives

Web applications can expose unsafe defaults, diagnostic resources, or weak browser protections. Manual review is useful but can be inconsistent. VulnRadar aims to make a small set of repeatable checks accessible through a clear interface, attach evidence to each result, and provide practical remediation guidance.

Objectives:

1. Implement selected response and safe content checks directly in Python.
2. Provide a usable web interface with input validation and understandable output.
3. Preserve scans and export results for review.
4. Demonstrate safe scope control, tests, diagrams, and honest limitations.

## Reference tools and comparison

Nuclei is known for template-driven checks against targets; Nikto is known for web server checks and content/configuration discovery. VulnRadar takes a deliberately small subset of these general ideas: explicit response rules associated with Nuclei-inspired passive checks, and server/cookie/fixed-path review associated with Nikto-inspired checks. The application does not invoke either reference tool, import their output, or claim feature parity. Its rules are independently implemented and visible in `backend/app/scanner.py`.

| Area | Nuclei-inspired portion | Nikto-inspired portion | VulnRadar implementation |
| --- | --- | --- | --- |
| Response configuration | Explicit indicators | Server configuration review | Header checks and version banner |
| Browser security | Passive response evidence | Cookie configuration review | Cookie flags and HTTPS mixed content |
| Content exposure | Template-style evidence idea | Common path checks | Seven fixed GET probes, conservative classification |
| Output | Finding records | Finding records | Severity, confidence, evidence, affected URL, remediation |

## Proposed system and architecture

The system uses React, Vite, Recharts, and Lucide icons for the browser client; FastAPI, Pydantic, and HTTPX for the service; and SQLite for durable scan history. Mermaid diagrams in `docs/diagrams.md` show the system, each reference-inspired workflow, and the input/output path.

## Methodology and algorithms

1. Parse the submitted URL and require HTTP or HTTPS, a hostname, and no embedded credentials.
2. Resolve the hostname once, deny non-global addresses by default, and pin each request to the first validated address. Preserve the original HTTP Host header and TLS SNI/certificate hostname when connecting to the pinned IP. A private/lab target requires the exact host string in the request allowlist.
3. Make one initial GET and seven fixed GET requests. Requests have connect/read timeouts, TLS verification, a fixed user-agent, redirect following disabled, and bounded response-body reads (250 KB for the page and 12 KB per probe).
4. Compare successful page responses against the header rules; accept either `X-Frame-Options` or CSP `frame-ancestors` as frame protection. Inspect cookie attributes as semicolon-delimited attributes, not substring matches. Only treat server version detail as a disclosure indicator when a server value contains digits.
5. Probe fixed diagnostic/exposure paths. Require content markers or a ZIP signature for higher-confidence exposure findings. A plain 200 response is only a low-confidence review note.
6. On HTTPS pages, look for literal HTTP `src` or `href` references in the bounded HTML body.
7. Deduplicate by check ID and affected URL. Assign the rule's severity and confidence, attach evidence and remediation, then compute the displayed prioritization score as `min(100, 40*critical + 20*high + 10*medium + 3*low)`.
8. Save the scan and findings as a JSON record in SQLite and render escaped values in the HTML report.

## Findings and risk interpretation

The tool reports indicators, not confirmed exploitability. Severity reflects the potential consequence of the specific observed condition; confidence reflects how directly response evidence supports the rule. An analyst should validate ownership, application behavior, compensating controls, and business context before assigning final organizational risk. The numerical dashboard score is a simple prioritization aid, not CVSS.

## Testing and experimental results

The controlled target is the bundled synthetic server at `http://127.0.0.1:8765/`. It binds only to loopback and uses fabricated content; the `.env` value is explicitly synthetic. In the final browser-driven unsafe run, baseline `f6ced712-616c-420f-a476-09463de1e56b` was created at `2026-12-20T13:16:18.878178+00:00` UTC. The application made eight bounded GET requests and reported 14 indicators: 1 critical, 2 high, 4 medium, 5 low, and 2 informational. The checks found missing response protections, cookie attributes, five marker-confirmed diagnostic/configuration resources, and two public files. These are fixture outcomes, not findings about a third-party service.

The same target in safe mode returned zero findings. Retest `2d165f79-7046-4b3b-9080-5079f85f689e` was created at `2026-12-20T13:16:53.285828+00:00` UTC. Comparing it with the saved unsafe baseline reported 14 resolved, 0 introduced, and 0 unchanged findings. The status code was 200 for both root requests. This demonstrates repeatable detection and comparison against the fixture; it does not establish broad scanner coverage or prove any real-world remediation.

The automated suite covers URL scope validation, private/loopback/link-local allowlisting, DNS rebinding prevention, HTTPS SNI preservation, the explicitly allowlisted loopback lab path, confirmed versus unconfirmed path responses, bounded response reads, unsuccessful response handling, scan persistence, escaped HTML reports, and same-target baseline comparison. On 20 December 2026, the current local backend run passed all 28 tests and the frontend production build passed. GitHub Actions run #12 passed both backend and frontend jobs for commit `e036baf` before the final submission files were added; the deliverable commit requires the final CI run before merge.

## Security controls and ethical limits

The project is intended for explicitly authorized targets. Private, loopback, and link-local addresses require explicit exact-host allowlisting. The scanner resolves a hostname once and pins its HTTP transport to a validated IP, preventing a second DNS lookup from redirecting the connection to a different address. Checks use GET, fixed paths, bounded requests, timeouts, and no automatic redirects. The scanner does not submit forms, exploit vulnerabilities, perform denial-of-service tests, brute-force credentials, or alter target data. The host allowlist is a scope aid, not a substitute for authorization.

## Limitations and challenges

VulnRadar does not crawl a site, execute JavaScript, authenticate, test business logic, fuzz inputs, identify all CVEs, or verify that remediation is effective. A reverse proxy or custom route may return misleading status codes. The scanner pins one validated address and does not fail over among DNS answers; this can make a multi-address target unavailable when the first address cannot be reached. Complex routing and proxy behavior remain outside this student prototype's assurance. The path list is intentionally short. Cookie policy depends on application context. Some headers are optional or need site-specific policy, so results require human review.

## Recommendations and retesting

For each validated finding, apply the remediation displayed by the tool in a controlled environment. Repeat the same assessment and compare evidence to determine whether that indicator disappeared. The synthetic safe-mode retest demonstrates the comparison flow. Verify behavior manually, particularly for CSP, frame protection, HSTS deployment, and cookies, because overly broad settings can break legitimate workflows.

## Conclusion and future work

The current prototype demonstrates an integrated interface, independently programmed checks inspired by two reference tools, risk-oriented output, persistent scan history, an exportable report, and same-target baseline comparison. Future improvements could include configurable rule packs, asynchronous job progress, authenticated lab profiles, JSON export, and richer evidence capture, subject to course scope and safe testing constraints.

## References

- Project 7 brief, *PT Projects Descriptions*, Penetration Testing (CSC-357), Namal University, Mianwali.
- Project source code and synthetic loopback lab results in this repository; accessed 20 December 2026.
- ProjectDiscovery, [Introduction to Nuclei Templates](https://docs.projectdiscovery.io/templates/introduction), accessed 20 December 2026.
- CIRT, [Nikto Manual: Introduction](https://cirt.net/nikto2-docs/introduction.html), accessed 20 December 2026.


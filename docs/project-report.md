# VulnRadar: Automated Vulnerability Assessment

**Course:** CSC-357 Penetration Testing  
**Institution:** Namal University, Mianwali  
**Group members:** Rayan Badar and Usman Ghani  
**Project:** Project 7 — VulnRadar  
**Implementation status:** Working local prototype; record final approved lab results and screenshots before submission.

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
2. Resolve the hostname and deny non-global addresses by default. A private/lab target requires the exact host string in the request allowlist.
3. Make one initial GET and seven fixed GET requests. Requests have connect/read timeouts, TLS verification, a fixed user-agent, and redirect following disabled.
4. Compare normalized response headers against the enabled policy rules. Inspect cookie attributes independently for each `Set-Cookie` header. Only treat server version detail as a disclosure indicator when a server value contains digits.
5. Probe fixed diagnostic/exposure paths. Require content markers or a ZIP signature for higher-confidence exposure findings. A plain 200 response is only a low-confidence review note.
6. On HTTPS pages, look for literal HTTP `src` or `href` references in the bounded HTML body.
7. Deduplicate by check ID and affected URL. Assign the rule's severity and confidence, attach evidence and remediation, then compute the displayed prioritization score as `min(100, 40*critical + 20*high + 10*medium + 3*low)`.
8. Save the scan and findings as a JSON record in SQLite and render escaped values in the HTML report.

## Findings and risk interpretation

The tool reports indicators, not confirmed exploitability. Severity reflects the potential consequence of the specific observed condition; confidence reflects how directly response evidence supports the rule. An analyst should validate ownership, application behavior, compensating controls, and business context before assigning final organizational risk. The numerical dashboard score is a simple prioritization aid, not CVSS.

## Testing and experimental results

Backend validation tests cover invalid schemes, missing schemes, private IP denial, and explicit lab allowlisting. A smoke scan was run against the local VulnRadar API with `127.0.0.1` explicitly allowlisted; the application made eight requests, saved the record, returned a result, and served an HTML report successfully. The React production bundle built successfully. These checks verify app operation, not vulnerability detection accuracy against a representative vulnerable target.

Before final submission, replace or supplement this paragraph with a run against an instructor-approved lab and include genuine screenshots and observed outputs. Do not claim findings that were not observed.

## Security controls and ethical limits

The project is intended for explicitly authorized targets. Private, loopback, and link-local addresses require explicit exact-host allowlisting. Checks use GET, fixed paths, bounded requests, timeouts, and no automatic redirects. The scanner does not submit forms, exploit vulnerabilities, perform denial-of-service tests, brute-force credentials, or alter target data. The host allowlist is a scope aid, not a substitute for authorization.

## Limitations and challenges

VulnRadar does not crawl a site, execute JavaScript, authenticate, test business logic, fuzz inputs, identify all CVEs, or verify that remediation is effective. A reverse proxy or custom route may return misleading status codes. DNS rebinding and complex network routing are outside this student prototype's assurance. The path list is intentionally short. Cookie policy depends on application context. Some headers are optional or need site-specific policy, so results require human review.

## Recommendations and retesting

For each validated finding, apply the remediation displayed by the tool in a controlled environment. Repeat the same assessment and compare evidence to determine whether that indicator disappeared. Verify behavior manually, particularly for CSP, frame protection, HSTS deployment, and cookies, because overly broad settings can break legitimate workflows.

## Conclusion and future work

The current prototype demonstrates an integrated interface, independently programmed checks inspired by two reference tools, risk-oriented output, persistent scan history, and an exportable report. Future improvements could include configurable rule packs, asynchronous job progress, authenticated lab profiles, JSON export, baseline comparison, and richer evidence capture, subject to course scope and safe testing constraints.

## References

- Project 7 brief, *PT Projects Descriptions*, Penetration Testing (CSC-357), Namal University, Mianwali.
- Project source code and local test results in this repository; consulted 19 December 2026.
- Nuclei and Nikto are named in the instructor-provided project brief as reference tools. Tool capabilities are characterized here at a high level; cite current official documentation in the final academic bibliography after checking the exact pages and access dates.


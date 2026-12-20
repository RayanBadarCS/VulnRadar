# VulnRadar

VulnRadar is an original, educational web assessment app for authorized websites and isolated lab targets. Its checks are inspired by ideas found in Nuclei and Nikto; the application does not call either tool. The scanner uses bounded, read-only HTTP requests and emits evidence, confidence, severity, and remediation for each indicator.

## Features

- React dashboard with scan form, severity chart, evidence cards, filtering, history, and report link.
- FastAPI backend with HTTP response analysis, common security header and cookie checks, server banner review, mixed-content review, and seven fixed safe path probes.
- SQLite scan history and a printable HTML report per scan.
- URL validation with a pinned validated DNS address, request timeouts, no redirect following, capped fixed probe list, and exact-host allowlisting for private/lab addresses.
- Tests for target scope, response classification, body limits, persistence, reports, and baseline comparison.
- Final submission package: a 14-section editable DOCX report, exported PDF, a 14-slide presentation with speaker notes for both members, diagrams, genuine loopback UI screenshots, and machine-readable scan comparison evidence.

## Run locally (Windows PowerShell)

Open two terminals in the project folder.

Backend:

```powershell
cd backend
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Frontend:

```powershell
cd frontend
npm install
npm run dev
```

Open http://localhost:5173. API docs are at http://localhost:8000/docs. SQLite data is saved to `backend/vulnradar.db`.

Run backend checks with `cd backend; python -m pytest -q` and build the UI with `cd frontend; npm ci; npm run build`. GitHub Actions runs both on pushes and pull requests.

## Lab target

Only scan targets for which you have explicit authorization. Private, loopback, and link-local IP targets are denied unless the exact hostname or IP is entered in the UI lab allowlist. The supplied demo fixture binds only to `127.0.0.1`; use it for the project demo and results in this repository. Scans use GET only, do not submit forms or mutate state, do not follow redirects, and send one initial page request plus seven fixed path requests. Response bodies are capped while being read.

## Current check set

Missing CSP, nosniff, frame protection, referrer policy, and (for HTTPS) HSTS; version-bearing Server header; cookie Secure/HttpOnly/SameSite flags; HTTPS mixed content; and conservative checks for exposed `.env`, Git metadata, server status, PHP info, ZIP backup, robots.txt, and security.txt. A 200 response alone is not treated as proof of a sensitive exposure.

## Limitations

This is a focused student project, not a replacement for a full scanner. It does not crawl links, execute JavaScript, test authentication, fuzz inputs, exploit vulnerabilities, or confirm CVEs. Findings are indicators and need context and manual validation.

## Submission and verified lab run

- The exact Project 7 section-by-section checklist is in [`docs/compliance-checklist.md`](docs/compliance-checklist.md); the Markdown report source is [`docs/project-report.md`](docs/project-report.md).
- Final deliverables: [`outputs/VulnRadar_Final_Report.docx`](outputs/VulnRadar_Final_Report.docx), [`outputs/VulnRadar_Final_Report.pdf`](outputs/VulnRadar_Final_Report.pdf), and [`outputs/VulnRadar_Final_Presentation.pptx`](outputs/VulnRadar_Final_Presentation.pptx).
- Genuine browser captures and architecture/workflow/severity diagrams are in `outputs/screenshots/` and `outputs/`.
- Latest UI-driven synthetic lab comparison: unsafe baseline `f6ced712-616c-420f-a476-09463de1e56b` (14 findings) and safe retest `2d165f79-7046-4b3b-9080-5079f85f689e` (14 resolved, 0 still present, 0 new). Full timestamps and comparison details are in [`outputs/lab-comparison.json`](outputs/lab-comparison.json). The target was only `http://127.0.0.1:8765/`.
- Latest local verification: 28 backend tests passed; frontend production build passed. The Vite output includes a bundle-size advisory for the current 647.53 kB minified JS chunk.

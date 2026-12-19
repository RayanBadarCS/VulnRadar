# VulnRadar

[![VulnRadar CI](https://github.com/RayanBadarCS/VulnRadar/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/RayanBadarCS/VulnRadar/actions/workflows/ci.yml)

VulnRadar is an original, educational web assessment app for authorized websites and isolated lab targets. Its checks are inspired by ideas found in Nuclei and Nikto; the application does not call either tool. The scanner uses bounded, read-only HTTP requests and emits evidence, confidence, severity, and remediation for each indicator.

## Features

- React dashboard with scan form, severity chart, evidence cards, filtering, history, and report link.
- FastAPI backend with HTTP response analysis, common security header and cookie checks, server banner review, mixed-content review, and seven fixed safe path probes.
- SQLite scan history and a printable HTML report per scan.
- URL validation, request timeouts, no redirect following, capped fixed probe list, and exact-host allowlisting for private/lab addresses.
- Tests for URL validation and private-target allowlisting.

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

Run backend checks with `cd backend; pytest` and build the UI with `cd frontend; npm run build`.

## Lab target

Only scan targets for which you have explicit authorization. Public internet targets are permitted only with authorization. Private, loopback, and link-local IP targets are denied unless the exact hostname or IP is entered in the UI lab allowlist. Use a dedicated local lab such as an instructor-approved intentionally vulnerable app. Scans use GET only, do not submit forms or mutate state, and send one initial page request plus seven fixed path requests. Keep demos inside your approved environment.

## Current check set

Missing CSP, nosniff, frame protection, referrer policy, and (for HTTPS) HSTS; version-bearing Server header; cookie Secure/HttpOnly/SameSite flags; HTTPS mixed content; and conservative checks for exposed `.env`, Git metadata, server status, PHP info, ZIP backup, robots.txt, and security.txt. A 200 response alone is not treated as proof of a sensitive exposure.

## Limitations

This is a focused student project, not a replacement for a full scanner. It does not crawl links, execute JavaScript, test authentication, fuzz inputs, exploit vulnerabilities, or confirm CVEs. Findings are indicators and need context and manual validation. The initial implementation includes the required integrated app, persistent results, visualizations, and HTML report; architecture/workflow diagrams and the formal project report/presentation should be added as submission artifacts.

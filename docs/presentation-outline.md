# VulnRadar presentation outline (10–15 minutes)

1. **Problem and scope (1 min):** what common web configuration indicators we assess and the authorization boundary.
2. **Reference tools (1.5 min):** high-level comparison of Nuclei and Nikto; clarify that this is an original safe subset, not a wrapper.
3. **Architecture (1 min):** walk through the system block diagram.
4. **Implementation (2 min):** URL validation, HTTP client limits, check rules, evidence and severity, SQLite.
5. **Live demo (3–4 min):** start `backend/demo_lab.py`, scan `http://127.0.0.1:8765/` with the exact host allowlist, inspect the 14 baseline findings, open the report, select the scan as a baseline, restart the fixture with `--safe`, and show the retest comparison. The fixture binds only to loopback.
6. **Testing and results (1.5 min):** show backend test and frontend CI status, then the observed fixture counts: 14 baseline indicators and 14 resolved after the safe-mode retest, with none introduced or unchanged.
7. **Limitations and ethics (1 min):** explain indicators, false positives, and unsupported tests.
8. **Questions (remaining time):** both members should be ready to explain the rules and code.

## Suggested member split

- Rayan: backend architecture, target validation, HTTP behavior, and selected check logic.
- Usman: frontend flow, result visualization, persistence/report behavior, and test/demo evidence.
- Both: tool comparison, severity reasoning, limitations, and live demonstration.

Adjust the split to match who actually implemented and understands each part.

## Demo checklist

1. Start the API and frontend locally, then run `python demo_lab.py` from `backend`.
2. In VulnRadar, scan `http://127.0.0.1:8765/` and enter `127.0.0.1` as the exact lab host.
3. Show finding evidence and the printable report; select this scan from Recent checks as the baseline.
4. Stop the fixture, restart with `python demo_lab.py --safe`, and run the retest.
5. Explain the observed comparison (14 resolved, 0 introduced, 0 unchanged) and remind the audience that the fixture uses fake data and does not represent a real site.


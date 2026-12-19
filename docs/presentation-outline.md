# VulnRadar presentation outline (10–15 minutes)

1. **Problem and scope (1 min):** what common web configuration indicators we assess and the authorization boundary.
2. **Reference tools (1.5 min):** high-level comparison of Nuclei and Nikto; clarify that this is an original safe subset, not a wrapper.
3. **Architecture (1 min):** walk through the system block diagram.
4. **Implementation (2 min):** URL validation, HTTP client limits, check rules, evidence and severity, SQLite.
5. **Live demo (3–4 min):** scan the instructor-approved lab target, inspect the chart and findings, open the report, show scan history. Never substitute a public target without written permission.
6. **Testing and results (1.5 min):** show validation tests, build result, real lab observations, and one retest after remediation.
7. **Limitations and ethics (1 min):** explain indicators, false positives, and unsupported tests.
8. **Questions (remaining time):** both members should be ready to explain the rules and code.

## Suggested member split

- Rayan: backend architecture, target validation, HTTP behavior, and selected check logic.
- Usman: frontend flow, result visualization, persistence/report behavior, and test/demo evidence.
- Both: tool comparison, severity reasoning, limitations, and live demonstration.

Adjust the split to match who actually implemented and understands each part.


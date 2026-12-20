# Project 7 compliance checklist

Source of truth: *PT Projects Descriptions.pdf*, Project 7 and common instructions. Page numbers below refer to the supplied 18-page PDF.

## Project 7 brief (page 7)

- [x] Original, integrated vulnerability assessment application implementing a safe subset inspired by both Nuclei and Nikto; neither reference program is merely wrapped or invoked.
- [x] Authorized target URL input.
- [x] HTTP response analysis.
- [x] Security header checks.
- [x] Safe identification of exposed files and directories.
- [x] Detection of selected known misconfiguration patterns.
- [x] Severity classification.
- [x] Vulnerability report generation.
- [x] Final report includes identified weaknesses, evidence, severity, affected components, potential impact, and suggested remediation.
- [x] Expected input is an authorized website or laboratory application URL.

## Common technical requirements (page 14)

- [x] One integrated application with original implementation logic from both reference tools.
- [x] User-friendly interface, input validation, and error handling.
- [x] Assessment results stored and organized.
- [x] Report generation/export option.
- [x] Tests cover successful, unsuccessful, and invalid inputs.
- [ ] Final DOCX/PDF report and PPTX presentation were withdrawn at the project owner request; they are not currently present.
- [x] Original source code and a working local application are included.
- [x] Assessment results are stored and compared for the same target.

## Mandatory diagrams and visualizations (pages 14–15)

- [x] System architecture block diagram includes UI, input validation, API, both tool-inspired implementations, results processing/correlation, database, and report generation.
- [x] Separate Nuclei-inspired workflow block diagram shows input, processing, techniques, and output.
- [x] Separate Nikto-inspired workflow block diagram shows input, processing, techniques, and output.
- [x] Input and output visualization shows the entered authorized target and displayed findings.
- [x] Results visualization includes the severity distribution and safe-mode comparison.

## Project report sections (page 16)

1. [x] Project title and group members.
2. [x] Introduction and problem statement.
3. [x] Reference tools and their functionalities.
4. [x] Comparison of the two reference tools.
5. [x] Proposed system and objectives.
6. [x] System architecture diagram.
7. [x] Individual workflow diagrams.
8. [x] Implementation methodology and algorithms.
9. [x] Screenshots of input and output.
10. [x] Testing and experimental results.
11. [x] Limitations and challenges.
12. [x] Security findings and recommendations.
13. [x] Conclusion and future enhancements.
14. [x] References.

## Presentation and evaluation (pages 1, 16–18)

- [x] Final group presentation lasts 10–15 minutes (12 minutes, 14 slides, with speaker allocations and notes).
- [x] Working application is demonstrated and implementation explained.
- [x] Both members participate and have assigned speaking/demo/Q&A portions.
- [x] Explain how both references work, which features were selected, independent implementation, algorithms, validation, limitations, and remediation.
- [x] Address findings/evidence, risk and business impact, prioritization, retesting, testing, diagrams, visualization, and demonstration.
- [x] Testing uses only the controlled, synthetic loopback lab; no public, university, or third-party target is used.

## Live verification record

- Latest browser-driven run: target `http://127.0.0.1:8765/`; unsafe baseline `f6ced712-616c-420f-a476-09463de1e56b` at `2026-12-20T13:16:18.878178+00:00` UTC; safe retest `2d165f79-7046-4b3b-9080-5079f85f689e` at `2026-12-20T13:16:53.285828+00:00` UTC; counts 14 findings, 14 resolved, 0 still present, 0 new.
- Genuine browser screenshots are in `outputs/screenshots/`, including input, summary, full unsafe findings, comparison panel, and full retest results.
- Local backend verification passed: 28 tests. Frontend production build passed (Vite reports only a bundle-size advisory). GitHub Actions passed before the owner requested withdrawal of final-format documents; regenerated final submission files are pending.

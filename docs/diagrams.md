# VulnRadar diagrams

## System architecture

```mermaid
flowchart LR
  U[Student / analyst] --> UI[React assessment console]
  UI -->|URL + optional exact lab allowlist| API[FastAPI validation and API]
  API --> SAFE[Target safety gate]
  SAFE --> HTTP[Bounded HTTP client\nTLS verify · timeout · no redirects]
  HTTP --> N[Nuclei-inspired checks\nheaders · mixed content · body caps]
  HTTP --> K[Nikto-inspired checks\ncookies · banner · fixed safe paths · body caps]
  N --> CORR[Normalize findings and severity]
  K --> CORR
  CORR --> DB[(SQLite scan history)]
  CORR --> UI
  DB --> REPORT[Escaped HTML report]
  REPORT --> UI
```

## Reference workflow A: Nuclei-inspired passive response checks

```mermaid
flowchart TD
  A[Validated authorized URL] --> B[GET page once with timeout]
  B --> C[Read status, headers, cookies and capped HTML]
  C --> D{Successful response?}
  D -->|Yes| E[Check expected response protections]
  D -->|No| J[Skip header and cookie absence claims]
  E --> F[CSP, nosniff, frame protection, referrer policy]
  E --> G[HSTS on HTTPS only]
  E --> H[HTTP resources in HTTPS HTML]
  F --> I[Evidence + confidence + severity]
  G --> I
  H --> I
  I --> K[Normalized finding]
```

## Reference workflow B: Nikto-inspired safe server checks

```mermaid
flowchart TD
  A[Validated authorized URL] --> B[Inspect server version banner]
  A --> C[Inspect Set-Cookie attributes]
  A --> D[Request fixed list of seven paths]
  D --> E[Read at most 12 KB]
  E --> F{Response classifier}
  F -->|Verified marker/signature| G[Exposure finding]
  F -->|Expected public file| H[Informational result]
  F -->|200 without confirmation| I[Low-confidence review note]
  F -->|Other response| J[No exposure claim]
  B --> J[Evidence and remediation]
  C --> J
  G --> K
  H --> K
  I --> K
```

## Input and output view

```mermaid
flowchart LR
  IN[Input: full HTTP(S) URL\noptional exact lab hostname allowlist] --> V[Validation and scope check]
  V --> ASSESS[Assessment]
  ASSESS --> OUT[Output: finding title, ID, severity, confidence, affected URL, evidence, remediation]
  OUT --> CHART[Severity chart and filters]
  OUT --> STORE[Saved scan history]
  STORE --> HTML[Printable HTML report]
```

## Results visualization

Dashboard uses a severity distribution bar chart and a finding table. Each finding shows check ID, severity, confidence, evidence, affected URL, and remediation. Scan cards show a bounded prioritization score and request/time metadata.


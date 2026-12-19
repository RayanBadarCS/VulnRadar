# VulnRadar diagrams

## System architecture

```mermaid
flowchart LR
  U[Student / analyst] --> UI[React assessment console]
  UI -->|URL + optional exact lab allowlist| API[FastAPI validation and API]
  API --> SAFE[Target safety gate]
  SAFE --> HTTP[Bounded HTTP client\nTLS verify · timeout · no redirects]
  HTTP --> N[Nuclei-inspired checks\nheaders · mixed content]
  HTTP --> K[Nikto-inspired checks\ncookies · banner · fixed safe paths]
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
  B --> C[Read status, headers, cookies and bounded HTML]
  C --> D{Check expected response protections}
  D --> E[CSP, nosniff, frame protection, referrer policy]
  D --> F[HSTS on HTTPS only]
  D --> G[HTTP resources in HTTPS HTML]
  E --> H[Evidence + confidence + severity]
  F --> H
  G --> H
  H --> I[Normalized finding]
```

## Reference workflow B: Nikto-inspired safe server checks

```mermaid
flowchart TD
  A[Validated authorized URL] --> B[Inspect server version banner]
  A --> C[Inspect Set-Cookie attributes]
  A --> D[Request fixed list of seven paths]
  D --> E{Response classifier}
  E -->|Verified marker/signature| F[Exposure finding]
  E -->|Expected public file| G[Informational result]
  E -->|200 without confirmation| H[Low-confidence review note]
  E -->|Other response| I[No exposure claim]
  B --> J[Evidence and remediation]
  C --> J
  F --> J
  G --> J
  H --> J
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


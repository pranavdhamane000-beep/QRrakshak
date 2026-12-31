# QRakshak — Architecture

Integrated offline backend (Modules A + B + C, SQLite, JSON API) with a local safety dashboard served at `/`.

## 1. System Architecture

```mermaid
flowchart TB
    subgraph INPUTS["Inputs"]
        EML[" .eml files / folder"]
        LOGS["Login events CSV / JSON"]
        HIST["Login history CSV / JSON"]
    end

    subgraph IFACE["Interfaces"]
        UI["Safety dashboard (static/)<br/>index.html · styles.css · app.js"]
        API["FastAPI JSON API + static hosting<br/>app.py"]
        CLI["CLI<br/>integration/cli.py"]
        SVC["QRakshakService<br/>integration/service.py"]
    end

    subgraph MA["Module A — Email, QR, UPI Extraction"]
        A_IN["process_email(raw_bytes)"]
        A_OUT["Links · url_details · QR payloads<br/>UPI details · suspicious files<br/>review reasons"]
        A_IN --> A_OUT
    end

    subgraph INT["Integration Pipeline — integration/pipeline.py"]
        B["Module B analyze_url()<br/>offline ML + rule engine"]
        AGG["Risk Aggregation<br/>HIGH / MEDIUM / LOW<br/>risk_score · review_required · indicators"]
        EVT["Event Builders<br/>email_event · url_events · qr_events"]
        A_OUT --> B
        B --> AGG
        A_OUT --> AGG
        AGG --> EVT
    end

    subgraph MC["Module C — Login Anomaly & Correlation"]
        L["Login Engine<br/>baseline · new device · unusual hour<br/>MFA fatigue · impossible travel"]
        CORR["Cross-Channel Correlation<br/>same user + HIGH email + LOGIN ALERT<br/>72h window"]
        TL["Timeline Builder"]
        AN["Incident Analytics"]
        L --> CORR
        EVT --> CORR
        L --> TL
        EVT --> TL
        L --> AN
    end

    subgraph DB["SQLite — integration/database.py"]
        T1[("emails<br/>PK email_id")]
        T2[("url_analyses")]
        T3[("login_events<br/>PK login_id")]
        T4[("correlations")]
        T5[("email_fingerprints<br/>PK raw_sha256")]
    end

    OUT["JSON responses / CLI output"]

    UI -->|"GET / · local JSON and file requests"| API
    EML --> API
    EML --> CLI
    LOGS --> API
    LOGS --> CLI
    HIST --> API
    HIST --> CLI
    API --> SVC
    CLI --> SVC

    SVC -->|"analyze_url() for UI URL checks"| B
    SVC --> A_IN
    SVC --> L
    SVC --> CORR
    SVC --> TL
    SVC --> AN

    SVC --> T1
    SVC --> T5
    SVC --> T2
    SVC --> T3
    CORR --> T4

    T1 -. stored data .-> SVC
    T3 -. stored data .-> SVC
    T4 -. stored data .-> SVC

    SVC --> OUT
    API --> OUT
    CLI --> OUT
```

### Checking a link in the dashboard

During FastAPI startup each worker calls `URLAnalyzer.preload()` in a worker thread
and awaits the offline prediction. The same analyzer handles email and URL requests.
Startup readiness is exposed through `GET /health`. Shutdown closes the SQLite service.

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant UI as Browser (static/ app.js)
    participant API as FastAPI app.py
    participant SVC as QRakshakService
    participant MB as Module B (shared cached URLAnalyzer)

    User->>UI: Paste a website address
    UI->>API: POST /api/url/analyze {"url": "..."}
    API->>SVC: analyze_url(url, email_id=None, user_id=None)
    SVC->>MB: analyze(url, email_id, user_id)
    MB-->>SVC: Module B contract JSON (scores, risk_level,<br/>resolved_url, manual_review, reasons, error, timestamp)
    SVC-->>API: result (no SQLite writes)
    API-->>UI: HTTP 200 JSON (invalid URLs: risk_level null + error)
    UI->>User: Verdict, reasons and next steps, with optional technical details
```

- The UI loads its HTML, CSS, JavaScript, typeface and icons locally from `static/`.
- Every untrusted value (URL, reasons, error) is written with `textContent`; the page never injects returned data as markup.
- Endpoint is stateless: URL checks never read or write SQLite.

## 2. Email Flow (Module A → Module B → SQLite)

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant API as FastAPI / CLI
    participant SVC as QRakshakService
    participant MA as Module A
    participant MB as Module B (cached URLAnalyzer)
    participant DB as SQLite

    User->>API: Upload .eml bytes
    API->>SVC: analyze_email() or ingest_email()
    opt Ingest only
        SVC->>DB: Look up SHA-256 of the full file
        break Exact repeat
            DB-->>SVC: Stored analysis
            SVC-->>API: Stored analysis with duplicate=true
        end
    end
    SVC->>MA: process_email(raw)
    MA-->>SVC: email_id, user_id, timestamp,<br/>URLs, QR payloads, UPI, files, review flags
    loop every extracted URL
        SVC->>MB: analyze_url(url, email_id, user_id)
        MB-->>SVC: risk_level, final_score, reasons, manual_review
    end
    SVC->>SVC: aggregate risk + build email/url/qr events
    opt Ingest only
        SVC->>DB: Save email, URL analyses and verified fingerprint atomically
    end
    SVC-->>API: analyzed email JSON (duplicate flag on ingest)
```

### Risk aggregation inside the integration layer

| Email risk | Rule |
|---|---|
| `HIGH` | Any URL rated `HIGH`, or any suspicious HTML/script attachment |
| `MEDIUM` | Displayed link destination mismatch, any URL `MEDIUM`, URL manual-review/error, any UPI payment request, or Module A `needs_review` |
| `LOW` | None of the above |

`risk_score` = max Module B `final_score` across URLs (`null` if no URLs). `review_required` is set for displayed link mismatches, manual-review URLs, failed analyses, Module A review flags, or invalid UPI.

## 3. Login, Correlation, Timeline & Analytics Flow

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant API as FastAPI / CLI
    participant SVC as QRakshakService
    participant MC as Module C
    participant DB as SQLite

    User->>API: POST /api/logins/analyze
    API->>SVC: process_login_events(events, history)
    SVC->>MC: analyze_login_events()
    MC-->>SVC: signals, signal_reasons, status, evidence
    SVC->>DB: Save logins and remove pairs for changed login records

    User->>API: POST /api/correlations/run
    API->>SVC: correlate_stored(window_hours=72)
    SVC->>DB: Begin write transaction and load stored emails + login events
    SVC->>MC: check_correlation() for same-user HIGH + LOGIN ALERT pairs
    MC-->>SVC: status + provisional temporal proximity score
    SVC->>DB: Replace all correlations and commit, even for zero pairs

    User->>API: GET /api/timeline
    API->>SVC: build_timeline()
    SVC->>DB: load stored email/URL/QR events + logins
    SVC->>MC: build_incident_timeline()
    MC-->>API: chronological timeline JSON

    User->>API: GET /api/analytics
    API->>SVC: analytics()
    SVC->>DB: load stored login results
    SVC->>MC: compute_incident_analytics()
    MC-->>API: counts by date / severity / signal
```

## 4. Persistence Model

```mermaid
erDiagram
    EMAILS ||--o{ URL_ANALYSES : "has"
    EMAILS ||--o{ EMAIL_FINGERPRINTS : "verified encodings"
    EMAILS ||--o{ CORRELATIONS : "email_event_id"
    LOGIN_EVENTS ||--o{ CORRELATIONS : "login_event_id"

    EMAILS {
        text email_id PK
        text user_id
        text timestamp
        text risk_level
        real risk_score
        int review_required
        text payload_json
    }
    EMAIL_FINGERPRINTS {
        blob raw_sha256 PK
        text email_id FK
    }
    URL_ANALYSES {
        int id PK
        text email_id FK
        text url
        text risk_level
        real final_score
        int manual_review
        text reasons_json
    }
    LOGIN_EVENTS {
        text login_id PK
        text user_id
        text timestamp
        text status
        int signal_count
        text payload_json
    }
    CORRELATIONS {
        text email_event_id PK
        text login_event_id PK
        text status
        int is_possible
        real confidence_score
        real time_difference_hours
        text payload_json
    }
```

## 5. Key boundaries

- **Offline by design:** Module B never resolves live URLs; unknown short links are flagged `manual_review: true`.
- **Never render `body_html` as markup.** The dashboard uses text nodes for all untrusted content, including technical details.
- **Provisional correlation score:** `100 * (1 - Δt / 72)` is temporal proximity, not a probability of account compromise.
- The dashboard supports links, QR images, email files, CSV sign-in imports, linked activity, timelines and reports. `integration/scan_tools.py` adapts images and CSV files for the existing analyzers. Unsaved checks stay in browser memory. Examples are opt-in and never enter SQLite.

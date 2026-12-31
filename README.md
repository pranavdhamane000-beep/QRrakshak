# QRakshak — Integrated Backend (Modules A + B + C)

Offline **quishing-to-incident** prototype backend. This workspace unifies the two
submission archives from `a b c module.zip` into one runnable backend with a shared
SQLite store and an integration layer. The **safety dashboard** at `http://127.0.0.1:8000/` checks links, QR images, email files and sign-ins locally.

| Part | Owner | Role |
|---|---|---|
| `module_a/` | Member 1 (Piyush) | Reads `.eml` files: links, QR payloads, UPI requests, suspicious HTML/script attachments. Never opens links or runs attachments. |
| `module_b/` | Member 2 | Offline hybrid URL phishing intelligence: TF-IDF + LogisticRegression model + deterministic rule engine. Zero network calls. |
| `module_c/` | Member 3 | Login anomaly detection, email ↔ login correlation (72 h window), multi-channel timeline, incident analytics. |
| `integration/` + `app.py` + `static/` | Integration | Wires A → B → C, aggregates email risk, persists to SQLite, exposes JSON API and CLI, and serves the local safety dashboard. |

Both zips shipped an identical copy of `module_b/`; it was de-duplicated into a single
`module_b/` (all 11 files verified byte-identical before merging). Sample data from both
archives lives under `sample_data/`; Module A's samples stay in `module_a/samples/`.

## Project layout

```text
D:\DT
├── module_a/                 # Module A + samples/ (29 tests moved to tests/test_module_a.py)
├── module_b/                 # Module B + trained artifacts/ (model.joblib, vectorizer.joblib)
├── module_c/                 # Module C + its tests/ suite
├── sample_data/
│   ├── module_b/url_fixtures.json
│   └── module_c/             # login CSVs, email/multichannel events, expected alerts
├── integration/
│   ├── pipeline.py           # A → B analysis, risk aggregation, Module C event builders
│   ├── database.py           # SQLite persistence
│   ├── service.py            # QRakshakService orchestration
│   └── cli.py                # CLI (demo / analyze-email / analyze-logins / serve)
├── app.py                    # FastAPI backend + serves the safety dashboard
├── static/
│   ├── index.html            # Dashboard and scan forms
│   ├── styles.css            # Offline stylesheet (no external fonts/CDNs)
│   └── app.js                # Local requests and plain-language results
├── tests/
│   ├── test_module_a.py
│   ├── test_module_b.py
│   └── test_integration.py   # 25 end-to-end integration/API/UI tests
├── requirements.txt          # Combined dependencies for all modules + backend
├── pytest.ini                # Runs all suites from the project root
└── README.md
```

## Setup

```powershell
python -m pip install -r requirements.txt
```

Verified with Python 3.14 and the packages currently installed in this environment.

## Run everything

```powershell
# All tests from the project root (expect 160 passed)
python -m pytest -q

# Measure FastAPI startup and first URL request separately
python benchmark_pipeline.py --startup

# End-to-end demo: ingest sample emails, analyze demo logins, correlate, timeline, analytics
python -m integration.cli demo --db data/demo.db

# Analyze a single .eml through Module A + Module B without saving
python -m integration.cli analyze-email module_a/samples/02_qr_in_pdf.eml

# Start the backend + safety dashboard, then open http://127.0.0.1:8000/
python -m integration.cli serve --db data/qrakashak.db
# or: uvicorn app:app --reload
# interactive API docs: http://127.0.0.1:8000/docs
```

`pytest.ini` enables `--disable-socket` for the whole suite. The API/UI tests
are marked `enable_socket` only because Windows' asyncio event loop needs an in-process
socketpair; they use Starlette's in-process `TestClient`, so no external traffic occurs.

## Model startup

Each FastAPI worker loads the vectorizer and classifier and runs one offline prediction
before accepting requests. URL and email analysis share the warmed analyzer. The
warm-up never visits a URL or saves a prediction. Standalone CLI analysis still loads
the model on demand.

Check `GET /health` for `ml_ready: true`. A failed warm-up returns HTTP 503 on the
health endpoint with `status: "degraded"` and `ml_ready: false`. Login analysis remains
available. Valid URLs return a manual-review error with null ML and final scores.
Restore the matching model and vectorizer in `module_b/artifacts/` and restart the
worker to retry. An injected analyzer without a preload method reports `ml_ready: null`.

## Safety dashboard

Open `http://127.0.0.1:8000/` after starting the server. The dashboard serves all fonts, icons and scripts locally.

- **Scanner** accepts a link, a QR image (PNG, JPEG or WebP) or a downloaded email (`.eml`). Choose **Check** for your result or **Try an example** for an unsaved example.
- Website links, including links inside QR codes, have a risk score out of 100. This is the existing analyzer score scaled for display. Payment and plain-text QR codes have no numeric score. The number shown for email is the highest link score. Attachments and other warnings also affect the email verdict.
- Read the main findings under the score. Scroll down or choose **View details** for the full address, payment information when relevant, and suggested actions. **Technical details** includes copy and export options. Exports can contain private email content.
- In **History**, select a total to filter results and select a row to review it. Medium or incomplete link checks appear under **Needs review**. Low risk cannot guarantee safety.
- The last 100 unsaved checks stay in this tab until reload or close. Checking links never opens websites. Only the local short-link map can expand a shortened address.
- Select the save option to store an email analysis in SQLite. The list includes up to 1,000 saved emails. Existing saved emails reuse their original analysis.
- Under **Sign-ins**, import two CSVs for recent and historical activity. Both require `user_id` and `timestamp` columns. Imported results persist locally.
- **Linked activity** compares high-risk saved emails with sign-in alerts for the same account. A close match in time cannot prove account compromise. **Timeline** shows saved events and **Reports** summarises saved email and sign-in activity.
- All returned content, including email bodies and suspicious links, is displayed as text.

## Integration contract

### `integration.analyze_email(raw_email_bytes, url_analyzer=None)`

Runs Module A `process_email()` and then Module B `analyze_url()` for every extracted
URL. Returns a JSON-serializable dictionary:

| Key | Meaning |
|---|---|
| `email_id`, `user_id` | Identifiers from Module A (`user_id` lowercased) |
| `email` | Full Module A output (includes raw `body_html` — **never render it**; show as text only) |
| `url_analyses` | Each Module B result plus `source`, `shown_text`, `file` from Module A's `url_details` |
| `risk_level` | Aggregated email risk: `HIGH`, `MEDIUM`, or `LOW` |
| `risk_score` | Maximum Module B `final_score` across URLs, or `null` when there are no URLs (never fabricated) |
| `review_required` | `true` for a displayed link mismatch, a Module A review flag, a URL needing review or failing analysis, or a UPI request without a VPA |
| `indicators` | Human-readable, de-duplicated reasons for the risk level and review flags (fed to Module C) |
| `email_event` | Module C-ready email event (`event_id`, `user_id`, `timestamp`, `risk`, `indicators`, `evidence`) |
| `url_events` | Module C timeline events for every URL (event IDs `<email_id>-URL-<n>`) |
| `qr_events` | Module C timeline events for every QR payload (URL, UPI, or text; IDs `<email_id>-QR-<n>`) |
| `analyzed_at` | UTC ISO 8601 analysis time |

### Email risk aggregation policy

| Risk | Trigger |
|---|---|
| `HIGH` | Any URL rated `HIGH` by Module B, **or** any suspicious HTML/script attachment flagged by Module A |
| `MEDIUM` | Displayed link mismatch, a URL rated `MEDIUM`, a URL needing manual review or failing analysis, a UPI payment request QR, or Module A `needs_review` |
| `LOW` | None of the above |

When an HTML link displays an explicit HTTP(S) URL, the pipeline compares its
registered domain or IP address with the destination and any offline expansion.
A mismatch triggers email review and a minimum email risk of `MEDIUM`. The URL's own
score is unchanged. Repeated destinations are scored once while their labels are checked.
Use `POST /api/emails/analyze` to check an email again under the new rules. Duplicate
ingestion deliberately returns the previously stored analysis.

### Cross-channel correlation

`integration.correlate_events()` sends candidate pairs to Module C
`check_correlation()`: same normalized `user_id`, email risk `HIGH`, login status
`LOGIN ALERT`. Timing rules (login after email, inclusive 72-hour window) and the
provisional temporal proximity score (`100 * (1 - dt / 72)`, **not** a probability of
account compromise) remain exactly as defined in Module C. Other pairs are filtered out
and not reported.

### SQLite persistence (`integration/database.py`)

Default database: `data/qrakashak.db` (override with `--db` or `QRAKSHAK_DB`).

| Table | Key | Notes |
|---|---|---|
| `emails` | `email_id` PK | The first stored analysis wins for each email ID |
| `email_fingerprints` | `raw_sha256` PK | Maps exact file contents to the saved email for quick repeat ingestion |
| `url_analyses` | `(email_id, url)` unique | Queryable URL scores/reasons; full evidence also inside `emails.payload_json` |
| `login_events` | `login_id` PK | Uses the supplied login or event ID, or generates a deterministic ID when both are missing |
| `correlations` | `(email_event_id, login_event_id)` PK | Current candidate pairs with an `is_possible` flag |

Email ingestion checks a SHA-256 digest of the entire file before extraction. An exact
repeat returns the saved analysis with `duplicate: true`, even after a restart.
Existing databases gain the fingerprint table automatically. An older email without a
fingerprint needs one scan to verify its extracted content. A changed file with the same
Message-ID also gets scanned. If the extracted content differs, the original record
remains unchanged and the new fingerprint is not added. Use `POST /api/emails/analyze`
for a fresh result without persistence.

Login analysis returns the generated ID in both `login_id` and `event_id`. Retrying the
same analyzed login reuses that ID. For older rows with missing IDs in the JSON payload,
the service recovers the existing SQLite key on read. Run `POST /api/correlations/run`
to rebuild previously skipped matches from the stored emails and logins.

To correct a login, submit the corrected event with its original `login_id`, including
the returned ID for an automatically identified login. A changed analysis immediately
removes that login's old correlations. An identical retry preserves them. Run
`POST /api/correlations/run` to compute any new matches and clear stale results from
older versions. A full run replaces the stored set in one transaction, even when the
result is empty. If the refresh fails, the previous set remains intact.

### JSON API (`app.py`)

| Method | Path | Description |
|---|---|---|
| `GET` | `/` | Local safety dashboard (`static/index.html`) |
| `GET` | `/static/*` | UI stylesheet and script |
| `GET` | `/health` | Service status and ML startup readiness |
| `POST` | `/api/url/analyze` | JSON `{ "url": "...", "email_id"?: "...", "user_id"?: "..." }`; stateless Module B analysis returning the full contract (invalid URLs return `200` with `risk_level: null` and `error: "invalid_url: ..."`) |
| `GET` | `/api/scans/examples` | Five bundled checks, no persistence |
| `POST` | `/api/qr/analyze` | Raw image bytes, up to 10 MB and 12 megapixels |
| `POST` | `/api/logins/import` | JSON with `events` and `history` as CSV strings |
| `POST` | `/api/emails/analyze` | Body = raw `.eml` bytes; analyze only, no persistence |
| `POST` | `/api/emails` | Body = raw `.eml` bytes; analyze + persist; returns `duplicate` flag |
| `GET` | `/api/emails?limit=100` | Stored email summaries (newest first) |
| `GET` | `/api/emails/{email_id}` | Full stored analysis, `404` if missing |
| `POST` | `/api/logins/analyze` | JSON: `{ "events": [...], "history": [...] }` or `"history_path": "sample_data/module_c/normal_logins.csv"`, plus optional Module C thresholds (`min_logins`, `mfa_threshold`, `speed_threshold`, `min_signals`, `assume_utc`) |
| `GET` | `/api/logins` | Stored login results |
| `POST` | `/api/correlations/run` | Optional JSON `{ "window_hours": 72 }`; correlates all stored emails with stored logins and persists results |
| `GET` | `/api/correlations?only_possible=true` | Stored correlation results |
| `GET` | `/api/timeline?user_id=` | Chronological timeline built from stored emails/QR/URL/logins (optional user filter) |
| `GET` | `/api/analytics` | Module C login analytics plus stored email counts by risk |

Example:

```powershell
curl.exe --data-binary "@module_a/samples/02_qr_in_pdf.eml" http://127.0.0.1:8000/api/emails/analyze
```

## Test status

```text
Module A tests        29 passed
Module B tests        59 passed
Module C tests        47 passed
Integration/API tests 25 passed
Total                160 passed
```

The integration tests cover: PDF-QR email → HIGH URL risk → email/URL/QR events;
aggregation-policy cases (safe plain/link, JS attachment, valid/invalid UPI, split QR,
missing date); unknown short-link manual review; correlation filtering; duplicate
email skipping; folder ingest with duplicates and bad files; end-to-end correlation
(25.5 h, 71 h, 72 h, 73 h boundary), timeline, analytics, SQLite persistence, the
FastAPI flow, and the safety dashboard (`GET /`, static assets served offline, safe
text-only rendering, `POST /api/url/analyze` contract, offline short-link resolution,
controlled invalid-URL results, `422` validation, and no persistence).

## Module documentation

- [Module A README](module_a/README.md)
- [Module B README](module_b/README.md)
- [Module C README](module_c/README.md) / [Module C test report](module_c/TEST_REPORT.md)

Original module docs may mention standalone folder layouts; in this workspace all
tests run from the project root via `pytest.ini`. Module B's note that `app.py` and
`database.py` (Member 4) were untouched refers to its original archive; in the
integrated workspace those responsibilities now live in `app.py` and
`integration/database.py`.

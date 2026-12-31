# Module C – Login Anomaly Detection and Cross-Channel Correlation

## 1. Module Overview
Module C (Member 3 of **QRakshak**) analyzes authentication logs to detect anomalous login behavior, correlates high-risk email events with subsequent login alerts for the same user, builds an evidence-rich chronological multi-channel incident timeline, and computes historical incident analytics. All outputs are JSON-serializable and designed for downstream integration without claiming definitive account compromise.

---

## 2. Features Implemented
### Core Features
1. **CSV & Structured Log Ingestion** (`load_login_logs`): Accepts CSV file paths, `pandas.DataFrame`, single dictionaries, or iterables of dictionaries with UTC normalization and safe numeric coercion.
2. **Per-User Behavioral Baseline** (`build_user_baselines`): Aggregates `total_logins`, `usual_login_hours` (UTC), `known_devices`, and `known_locations` `(latitude, longitude)`.
3. **Explicit Insufficient-Baseline Handling**: Flags unknown users and users below the configurable provisional minimum login history (`PROVISIONAL_MIN_BASELINE_LOGINS = 3`).
4. **Impossible-Travel Detection** (`detect_impossible_travel`): Haversine distance + chronological time delta with clamped math domain and configurable `speed_threshold = 900.0` km/h.
5. **New-Device Detection** (`detect_new_device`): Compares incoming `device_id` against the user's known devices.
6. **Repeated MFA Attempt Detection** (`detect_mfa_fatigue`): Flags attempts at or above configurable `PROVISIONAL_MFA_THRESHOLD = 3`.
7. **Unusual Login-Hour Detection** (`detect_unusual_hour`): Checks UTC hour (`0–23`) against user baseline hours.
8. **Two-or-More-Signal Alert Rule** (`analyze_login`): Triggers `"LOGIN ALERT"` when `signal_count >= min_signals` (default `2`).
9. **Cross-Channel Correlation** (`check_correlation`): Correlates same-user `"HIGH"` risk emails with `"LOGIN ALERT"` events occurring after the email within `72.0` hours (preserving the existing exactly-72-hour boundary).
10. **Temporal Proximity Scoring**: Computes `100 * (1 - time_difference_hours / 72)` as a provisional temporal proximity score (not a probability of compromise).
11. **Evidence & ID Preservation**: Preserves `event_id` / `login_id`, `email_event_id`, `user_id`, UTC `timestamp`, `signals`, `signal_reasons`, `review_flags`, and supporting `evidence`.
12. **UTC Timestamp Consistency** (`parse_utc_timestamp`): Normalizes timezone-aware ISO-8601 strings (e.g., `Z`, `+05:30`) and datetimes to UTC.
13. **Safe Missing/Invalid Field Handling**: Handles `None`, `NaN`, `inf`, malformed timestamps, invalid coordinates, and non-numeric values without crashing.
14. **Structured JSON-Serializable Output**: All engine, correlation, timeline, and analytics functions return plain Python dictionaries/lists.

### Add-On Features
1. **Evidence-Rich Chronological Incident Timeline** (`build_incident_timeline`): Merges email, QR, URL, and login events in UTC chronological order while preserving missing-timestamp events at the end.
2. **Explainable Confidence Breakdown** (`confidence_breakdown`): Breaks down condition checks, time difference, time-decay factor, and temporal proximity score.
3. **Historical Incident Analytics** (`compute_incident_analytics`): Summarizes `total_incidents`, `incidents_by_date`, `incidents_by_severity`, and `incidents_by_signal_type`.
4. **Additional Baseline Safeguards**: Insufficient historical data, timezone ambiguity (`timezone_ambiguity_review`), and VPN-related location change review (`vpn_location_change_review` as an advisory review flag, not definitive VPN detection).

---

## 3. Architecture and Workflow
1. **Ingest & Normalize**: `login_reader.load_login_logs` -> `utils.parse_utc_timestamp` & numeric coercion.
2. **Baseline**: `baseline.build_user_baselines` builds per-user history and safeguard flags.
3. **Detect**: `new_device_detection`, `unusual_hour_detection`, `mfa_detection`, and `impossible_travel` evaluate individual signals.
4. **Aggregate**: `login_analyzer.analyze_login` applies the `>= 2` signal threshold; `login_engine.analyze_login_event` / `analyze_login_events` produce structured evidence.
5. **Correlate & Summarize**: `correlation.check_correlation` links high-risk emails to login alerts; `timeline.build_incident_timeline` and `analytics.compute_incident_analytics` produce investigation timelines and counts.

---

## 4. File and Folder Structure
```text
D:\QRakshak\
├── module_c/
│   ├── __init__.py
│   ├── utils.py
│   ├── login_reader.py
│   ├── baseline.py
│   ├── new_device_detection.py
│   ├── unusual_hour_detection.py
│   ├── mfa_detection.py
│   ├── impossible_travel.py
│   ├── login_analyzer.py
│   ├── login_engine.py
│   ├── correlation.py
│   ├── timeline.py
│   ├── analytics.py
│   ├── README.md
│   ├── TEST_REPORT.md
│   └── tests/
│       ├── test_utils_and_impossible_travel.py
│       ├── test_phase2_ingestion_baseline_detectors.py
│       ├── test_login_analyzer.py
│       ├── test_login_engine.py
│       ├── test_correlation.py
│       ├── test_timeline_and_analytics.py
│       └── test_end_to_end_datasets.py
└── sample_data/
    └── module_c/
        ├── normal_logins.csv
        ├── test_logins_anomalies.csv
        ├── test_email_events.json
        ├── test_multichannel_events.json
        └── expected_alerts.json
```

---

## 5. Dependencies and Installation
- Python 3.10+ (verified on Python 3.14.7 in `D:\QRakshak\.venv`)
- `pandas`
- `pytest` (for running tests)

Using the project virtual environment from `D:\QRakshak`:
```powershell
.\.venv\Scripts\python.exe -m pip install pandas pytest
```

---

## 6. Dataset Descriptions (`sample_data/module_c/`)
All datasets are 100% synthetic (`@example.com`, RFC 5737 test IPs, no real PII or live URLs):
- `normal_logins.csv`: 5 baseline `success` logins for `asha@example.com` (3 rows) and `rahul@example.com` (2 rows).
- `test_logins_anomalies.csv`: 14 synthetic scenarios covering normal login, single signals, 2–4 signal alerts, insufficient baseline, missing/invalid fields, simulated VPN review (`is_vpn=True`), and 71h/72h/73h correlation boundaries.
- `test_email_events.json`: Synthetic HIGH and MEDIUM risk email events.
- `test_multichannel_events.json`: Synthetic QR and URL events (including a missing-timestamp URL fixture).
- `expected_alerts.json`: Expected signals, alert status, baseline status, review flags, and analytics totals for dataset-driven tests.

---

## 7. Input and Output Schemas
### Login Event Input (dict / CSV row)
- `login_id` (or `event_id`), `user_id`, `timestamp` (UTC/offset ISO-8601), `latitude`, `longitude`, `device_id`, `ip_address`, `mfa_attempts`, optional `is_vpn`, `vpn_suspected`, `proxy_or_vpn` and `timezone_ambiguous`.
- Any VPN field can supply a positive hint with Boolean `true`, numeric `1`, or the strings `true`, `1`, `yes`, `on`, `y` or `t`. String matching ignores case and surrounding whitespace. False, missing and unrecognized values supply no hint. A known device changing location can independently trigger a review.

### `analyze_login_event()` Output
- `event_id`, `login_id`, `user_id`, `timestamp`, `signals`, `signal_count`, `signal_reasons`, `baseline_status`, `review_flags`, `status` (`"LOGIN ALERT"` | `"NO LOGIN ALERT"`), `evidence`.

### `check_correlation()` Output
- `status`, `email_event_id`, `login_event_id`, `user_id`, `time_difference_hours` (when computed), `confidence_score`, `confidence_breakdown`, `evidence`.

---

## 8. How to Execute the Login Engine
From `D:\QRakshak`:
```powershell
.\.venv\Scripts\python.exe -m module_c.login_engine
```

---

## 9. How to Execute Correlation
From `D:\QRakshak`:
```powershell
.\.venv\Scripts\python.exe -m module_c.correlation
```

---

## 10. How to Run All Tests
From `D:\QRakshak`:
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

---

## 11. Prototype Thresholds and Formulas
All thresholds are configurable parameters with preserved prototype defaults:
- `PROVISIONAL_MIN_BASELINE_LOGINS = 3` (`baseline.py`)
- `PROVISIONAL_MFA_THRESHOLD = 3` (`mfa_detection.py`)
- `speed_threshold = 900.0` km/h (`impossible_travel.py`)
- `PROVISIONAL_MIN_ALERT_SIGNALS = 2` (`login_analyzer.py`)
- `PROVISIONAL_CORRELATION_WINDOW_HOURS = 72.0` (`correlation.py`, inclusive at `<= 72.0`)
- Temporal proximity score: `round(100 * (1 - time_difference_hours / 72.0), 2)` (`correlation.py`)

---

## 12. Known Limitations
- Thresholds (`min_logins=3`, `mfa_threshold=3`, `speed_threshold=900.0`, `72.0`h window) are provisional prototype defaults, not empirically calibrated values.
- `unusual_hour_detection.py` uses exact UTC hour membership rather than a statistical window or per-user local timezone conversion.
- `vpn_location_change_review` is an advisory review flag based on simulated indicators or location change with a known device; it is not definitive VPN/proxy detection.
- `code coverage` percentage tooling (`pytest-cov` / `coverage`) is not installed in `.venv`.

---

## 13. Safety Constraints
- Synthetic data only; no real personal, credential, or financial data.
- Never visits external/suspicious URLs or makes outbound network requests.
- Correlation and temporal proximity scores never claim proof or probability of account compromise.

---

## 14. Integration Notes for Member 4
- Import `analyze_login_event` / `analyze_login_events` from `module_c.login_engine`, `check_correlation` from `module_c.correlation`, `build_incident_timeline` from `module_c.timeline`, and `compute_incident_analytics` from `module_c.analytics`.
- All returned objects are plain JSON-serializable Python dictionaries/lists ready for API responses, database persistence, or dashboard rendering.
- Display `confidence_score` as a **temporal proximity score** alongside `confidence_breakdown["note"]` and surface `review_flags` for analyst review.

# Module C – Final Test Report

## 1. Test Command & Environment
- **Command:** `.\.venv\Scripts\python.exe -m pytest -v` (executed from `D:\QRakshak`)
- **Python / Pytest:** Python 3.14.7, pytest 9.2.0
- **Coverage Tooling:** `coverage` / `pytest-cov` is not installed in `.venv`; requirement-level coverage is reported below without fabricated percentages.

---

## 2. Summary Results
- **Total Tests Executed:** 44
- **Passed:** 44
- **Failed:** 0
- **Standalone Demo Commands:**
  - `.\.venv\Scripts\python.exe -m module_c.login_engine` -> Exit code `0`
  - `.\.venv\Scripts\python.exe -m module_c.correlation` -> Exit code `0`

---

## 3. Test Suite Breakdown

| Test File | Tests | Result | Scope Covered |
| :--- | :---: | :---: | :--- |
| `test_utils_and_impossible_travel.py` | 9 | 9 PASSED | UTC parsing (`Z`, offsets, naive, invalid), coordinate validation, Haversine antipodal clamping, chronological ordering, configurable speed threshold, zero-stdout imports |
| `test_phase2_ingestion_baseline_detectors.py` | 7 | 7 PASSED | CSV & structured log loading, UTC normalization, missing/invalid fields, baseline calculation & insufficient history, new device, unusual hour & timezone ambiguity, MFA thresholds & `None`/`NaN` |
| `test_login_analyzer.py` | 6 | 6 PASSED | 0–4 signals against `module_c.login_analyzer.analyze_login`, backward-compatible 3-arg call, `review_flags` |
| `test_login_engine.py` | 8 | 8 PASSED | Normal login, single signals below threshold, impossible travel + 2-signal alert, 4-signal alert with evidence & JSON serializability, insufficient baseline, missing/invalid fields, VPN review flag, batch analysis |
| `test_correlation.py` | 9 | 9 PASSED | Valid correlation, 71h/72h/73h boundaries, different users, login before email, medium-risk email, non-alert login, UTC offset equivalence, missing/`NaN`/invalid fields, evidence preservation, `confidence_breakdown` |
| `test_timeline_and_analytics.py` | 2 | 2 PASSED | Multi-channel chronological timeline (email, QR, URL, login), missing-timestamp preservation, analytics by date/severity/signal type |
| `test_end_to_end_datasets.py` | 3 | 3 PASSED | Full dataset-driven pipeline verification against `normal_logins.csv`, `test_logins_anomalies.csv`, `test_email_events.json`, `test_multichannel_events.json`, and `expected_alerts.json` |

---

## 4. Core & Add-On Feature Coverage
- **Core Features 1–14:** All 14 core requirements are implemented and covered by automated unit and dataset-driven integration tests.
- **Add-On Features 1–4:**
  - Evidence-rich chronological incident timeline: Covered (`test_timeline_and_analytics.py`, `test_end_to_end_datasets.py`).
  - Explainable confidence breakdown: Covered (`test_correlation.py`).
  - Historical incident analytics (date, severity, signal type): Covered (`test_timeline_and_analytics.py`, `test_end_to_end_datasets.py`).
  - Additional baseline safeguards (insufficient history, timezone ambiguity, VPN location change review): Covered (`test_phase2_ingestion_baseline_detectors.py`, `test_login_engine.py`, `test_end_to_end_datasets.py`).

---

## 5. Known Limitations & Untested Scenarios
- **Provisional Thresholds:** `min_logins=3`, `mfa_threshold=3`, `speed_threshold=900.0`, and `72.0`-hour correlation window are prototype defaults requiring team calibration.
- **Line/Branch Coverage Metrics:** Not measured because `coverage` / `pytest-cov` is not installed in `.venv`.
- **Scale/Performance Testing:** Tested on small synthetic hackathon fixtures; high-volume log throughput (e.g., 100k+ rows) has not been benchmarked.
- **Live Integration:** Member 4's application and database integration is intentionally excluded from Module C standalone tests.

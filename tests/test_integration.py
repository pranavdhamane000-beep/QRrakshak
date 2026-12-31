"""End-to-end tests for the integrated QRakshak backend (Modules A + B + C)."""

from __future__ import annotations

import csv
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage
from pathlib import Path

import pytest

from integration import (
    QRakshakDatabase,
    QRakshakService,
    analyze_email,
    correlate_events,
)

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "module_a" / "samples"
MODULE_C_DATA = ROOT / "sample_data" / "module_c"
NORMAL_LOGINS = MODULE_C_DATA / "normal_logins.csv"
ANOMALY_LOGINS = MODULE_C_DATA / "test_logins_anomalies.csv"


def _high_risk_email(
    *,
    to: str = "asha@example.com",
    body: str = "Your KYC is pending. Verify now: http://sbi-kyc-update.xyz/login?verify=pan",
    date: str = "Mon, 28 Dec 2026 09:00:00 +0000",
    message_id: str = "<integration-high-risk@demo.example>",
) -> bytes:
    msg = EmailMessage()
    msg["From"] = "SBI Support <help@sbi-kyc-update.example>"
    msg["To"] = to
    msg["Subject"] = "[TEST] KYC verification required"
    msg["Date"] = date
    msg["Message-ID"] = message_id
    msg.set_content(body)
    return msg.as_bytes()


def _csv_records(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


# ---------- Pipeline: Module A -> Module B -> Module C event shapes ----------


def test_email_pipeline_high_risk_pdf_qr():
    result = analyze_email((SAMPLES / "02_qr_in_pdf.eml").read_bytes())

    assert result["risk_level"] == "HIGH"
    assert result["review_required"] is False
    assert result["risk_score"] == pytest.approx(0.9897, abs=0.05)
    assert len(result["url_analyses"]) == 1

    analysis = result["url_analyses"][0]
    assert analysis["url"] == "http://sbi-kyc-update.example/login?user=asha"
    assert analysis["risk_level"] == "HIGH"
    assert analysis["source"] == "qr_pdf_page_2"
    assert analysis["email_id"] == result["email_id"]
    assert analysis["user_id"] == "asha@demo.example"

    event = result["email_event"]
    assert event["event_id"] == result["email_id"]
    assert event["user_id"] == "asha@demo.example"
    assert event["timestamp"] == "2026-12-29T04:30:00Z"
    assert event["risk"] == "HIGH" and event["risk_level"] == "HIGH"
    assert event["evidence"]["url_analyses"][0]["url"] == analysis["url"]
    assert any("brand impersonation" in ind for ind in event["indicators"])

    url_events = result["url_events"]
    assert len(url_events) == 1
    assert url_events[0]["event_id"] == f"{result['email_id']}-URL-1"
    assert url_events[0]["timestamp"] == event["timestamp"]
    assert url_events[0]["risk_level"] == "HIGH"
    assert url_events[0]["url_metadata"]["final_score"] == analysis["final_score"]

    qr_events = result["qr_events"]
    assert len(qr_events) == 1
    assert qr_events[0]["event_id"] == f"{result['email_id']}-QR-1"
    assert qr_events[0]["qr_metadata"]["kind"] == "url"
    assert qr_events[0]["qr_metadata"]["source"] == "qr_pdf_page_2"
    assert qr_events[0]["risk_level"] == "HIGH"

    json.dumps(result)  # must be JSON serializable for API/DB


def test_email_pipeline_aggregation_policy_cases():
    def run(name: str) -> dict:
        return analyze_email((SAMPLES / f"{name}.eml").read_bytes())

    safe_plain = run("08_safe_plain")
    assert safe_plain["risk_level"] == "LOW"
    assert safe_plain["review_required"] is False
    assert safe_plain["url_analyses"] == []
    assert safe_plain["indicators"] == [
        "no suspicious URL, attachment, or payment indicators detected"
    ]

    safe_link = run("09_safe_link")
    assert safe_link["risk_level"] == "LOW"
    assert safe_link["url_analyses"][0]["risk_level"] == "LOW"
    assert safe_link["risk_score"] == 0.005

    js_attachment = run("04_js_attachment")
    assert js_attachment["risk_level"] == "HIGH"
    # Sender-brand mismatch in 04_js_attachment (SBI Support from non-official domain) is scored by text_analysis
    assert js_attachment["risk_score"] == 0.4
    assert any("suspicious attachment" in ind for ind in js_attachment["indicators"])

    upi = run("05_upi_refund")
    # Escalated to HIGH by analyze_message_text() (refund + scan QR + SBI sender-brand mismatch)
    assert upi["risk_level"] == "HIGH"
    assert upi["text_analysis"]["risk_level"] == "HIGH"
    assert upi["review_required"] is False
    assert upi["qr_events"][0]["qr_metadata"]["kind"] == "upi"
    assert any("UPI payment request" in ind for ind in upi["indicators"])
    assert any("message text:" in ind for ind in upi["indicators"])

    invalid_upi = run("18_upi_missing_id")
    # Escalated to HIGH by analyze_message_text() (refund + scan QR + SBI sender-brand mismatch)
    assert invalid_upi["risk_level"] == "HIGH"
    assert invalid_upi["text_analysis"]["risk_level"] == "HIGH"
    assert invalid_upi["review_required"] is True
    assert any("missing VPA" in ind for ind in invalid_upi["indicators"])

    split_qr = run("06_split_qr")
    # Escalated to HIGH by analyze_message_text() (account locked + scan QR + SBI sender-brand mismatch)
    assert split_qr["risk_level"] == "HIGH"
    assert split_qr["text_analysis"]["risk_level"] == "HIGH"
    assert split_qr["review_required"] is True
    assert any("manual review" in ind for ind in split_qr["indicators"])

    no_date = run("12_no_date")
    assert no_date["email"]["timestamp"] is None
    assert no_date["risk_level"] == "MEDIUM"
    assert no_date["review_required"] is True
    assert no_date["email_event"]["timestamp"] is None


def test_unknown_short_link_requires_manual_review():
    raw = _high_risk_email(
        body="Open this link: https://bit.ly/unmapped-mystery-qr-999",
        message_id="<integration-shortlink@demo.example>",
    )
    result = analyze_email(raw)
    analysis = result["url_analyses"][0]
    assert analysis["manual_review"] is True
    assert analysis["risk_level"] == "HIGH"
    assert result["review_required"] is True
    assert result["risk_level"] == "HIGH"
    assert any("manual review" in ind for ind in result["indicators"])


def test_displayed_destination_mismatch_requires_review():
    sample = analyze_email((SAMPLES / "07_link_mismatch.eml").read_bytes())
    assert sample["review_required"] and sample["risk_level"] == "HIGH"
    assert any("sbi.co.in" in reason and "sbi-kyc-update.example" in reason
               for reason in sample["email_event"]["evidence"]["review_reasons"])

    msg = EmailMessage()
    msg["To"] = "asha@example.com"
    msg["Date"] = "Mon, 28 Dec 2026 09:00:00 +0000"
    target = "https://www.python.org"
    msg.set_content(target)
    msg.add_alternative(f'<a href="{target}">https://sbi.co.in</a>', subtype="html")
    result = analyze_email(msg.as_bytes())
    assert result["url_analyses"][0]["risk_level"] == "LOW"
    assert len(result["url_analyses"]) == 1
    assert result["risk_level"] == "MEDIUM" and result["review_required"]


def test_displayed_link_same_site_and_button_are_not_mismatches():
    msg = EmailMessage()
    msg["To"] = "asha@example.com"
    msg["Date"] = "Mon, 28 Dec 2026 09:00:00 +0000"
    msg.set_content(
        '<a href="https://www.python.org">https://docs.python.org/</a>'
        '<a href="https://www.python.org">Read more</a>'
        '<a href="https://bit.ly/qr-demo-gov-portal">https://incometax.gov.in/</a>',
        subtype="html",
    )
    result = analyze_email(msg.as_bytes())
    assert not result["review_required"]
    assert result["risk_level"] == "LOW"


def test_invalid_email_raises_value_error():
    with pytest.raises(ValueError):
        analyze_email(b"this is not an email")


# ---------- Direct correlation helper ----------


def test_correlate_events_filters_pairs_by_user_risk_and_alert():
    emails = json.loads((MODULE_C_DATA / "test_email_events.json").read_text(encoding="utf-8"))
    logins = [
        {
            "event_id": "LOGIN_ALERT",
            "user_id": "asha@example.com",
            "timestamp": "2026-12-29T10:30:00Z",
            "status": "LOGIN ALERT",
        },
        {
            "event_id": "LOGIN_SAFE",
            "user_id": "asha@example.com",
            "timestamp": "2026-12-29T10:30:00Z",
            "status": "NO LOGIN ALERT",
        },
        {
            "event_id": "LOGIN_OTHER",
            "user_id": "priya@example.com",
            "timestamp": "2026-12-29T10:30:00Z",
            "status": "LOGIN ALERT",
        },
    ]
    results = correlate_events(emails, logins)

    # Only EMAIL_HIGH_01 + asha's LOGIN ALERT is a plausible cross-channel pair.
    assert len(results) == 1
    assert results[0]["email_event_id"] == "EMAIL_HIGH_01"
    assert results[0]["login_event_id"] == "LOGIN_ALERT"
    assert results[0]["status"] == "Possible cross-channel correlation"
    assert results[0]["time_difference_hours"] == 25.5
    assert results[0]["confidence_score"] == 64.58


# ---------- Service + SQLite ----------


def test_missing_login_id_direct_correlation_and_legacy_read(tmp_path):
    path = tmp_path / "legacy.db"
    event = {
        "user_id": "asha@example.com", "status": "LOGIN ALERT",
        "timestamp": "2026-12-29T10:30:00Z", "event_id": None, "login_id": None,
    }
    service = QRakshakService(path)
    try:
        email = service.ingest_email(_high_risk_email())
        service.db.save_login_events([event])
        pair, = service.correlate_events([email], [event])
        assert pair["login_event_id"].startswith("LOGIN-AUTO-")
        assert service.list_correlations() == [pair]
        assert event["login_id"] is None  # Leave the caller's input untouched.
    finally:
        service.close()

    # Older databases stored the generated ID in the primary key only.
    conn = sqlite3.connect(path)
    try:
        with conn:
            key, payload = conn.execute("SELECT login_id, payload_json FROM login_events").fetchone()
            assert key == pair["login_event_id"] == json.loads(payload)["event_id"]
            assert json.loads(payload)["login_id"] == key
            conn.execute("UPDATE login_events SET payload_json = ?", (json.dumps(event),))
            conn.execute("DELETE FROM correlations")
    finally:
        conn.close()

    reopened = QRakshakService(path)
    try:
        login, = reopened.list_login_events(limit=1)
        assert login["login_id"] == login["event_id"] == key
        assert reopened.correlate_stored() == [pair]
        assert reopened.list_correlations(only_possible=True) == [pair]
    finally:
        reopened.close()


def test_service_ingest_email_deduplicates_by_email_id(tmp_path, monkeypatch):
    service = QRakshakService(db_path=tmp_path / "svc.db")
    try:
        raw = _high_risk_email()
        first = service.ingest_email(raw)
        assert first["risk_level"] == "HIGH"
        assert first["duplicate"] is False

        service.close()
        service = QRakshakService(db_path=tmp_path / "svc.db")
        monkeypatch.setattr(service, "analyze_email", lambda raw: pytest.fail("reanalyzed duplicate"))
        second = service.ingest_email(raw)
        assert second == {**first, "duplicate": True}

        listed = service.list_emails()
        assert len(listed) == 1
        assert listed[0]["email_id"] == first["email_id"]
        assert listed[0]["risk_level"] == "HIGH"
        assert listed[0]["user_id"] == "asha@example.com"

        stored = service.get_email(first["email_id"])
        assert stored is not None
        assert stored["risk_level"] == "HIGH"
        assert "duplicate" not in stored
        assert stored["email"]["email_id"] == first["email_id"]
    finally:
        service.close()


def test_duplicate_ingest_checks_bytes_and_preserves_analysis_only_path(monkeypatch):
    from integration import pipeline

    service = QRakshakService(":memory:")
    calls = []
    original = pipeline.process_email

    def counted(raw):
        calls.append(raw)
        return original(raw)

    monkeypatch.setattr(pipeline, "process_email", counted)
    raw = _high_risk_email(body="Original text")
    changed = _high_risk_email(body="Updated text")
    try:
        first = service.ingest_email(raw)
        assert service.ingest_email(raw) == {**first, "duplicate": True}
        assert calls == [raw]
        # The same Message-ID alone must never bypass inspection of changed bytes.
        assert service.ingest_email(changed)["duplicate"] is True
        assert calls == [raw, changed]
        assert len(service.list_emails()) == 1
        assert service.analyze_email(raw)["email_id"] == first["email_id"]
        assert calls == [raw, changed, raw]
    finally:
        service.close()


def test_duplicate_ingest_indexes_existing_rows_and_equivalent_encodings(monkeypatch):
    service = QRakshakService(":memory:")
    raw = (SAMPLES / "01_phishing_qr.eml").read_bytes()
    other = (SAMPLES / "17_duplicate_of_01.eml").read_bytes()
    try:
        # An older database has the analysis but no raw file fingerprint.
        stored = service.analyze_email(raw)
        assert service.db.save_email_analysis(stored)
        for message in (raw, other):
            assert service.ingest_email(message) == {**stored, "duplicate": True}
        monkeypatch.setattr(service, "analyze_email", lambda raw: pytest.fail("reanalyzed duplicate"))
        for message in (raw, other):
            assert service.ingest_email(message) == {**stored, "duplicate": True}
    finally:
        service.close()


def test_concurrent_duplicate_ingest_without_message_id(monkeypatch):
    service = QRakshakService(":memory:")
    raw = b"To: a@example.com\nSubject: hello\n\nhello"
    calls = []
    original = service.analyze_email

    def counted(message):
        calls.append(message)
        return original(message)

    monkeypatch.setattr(service, "analyze_email", counted)
    try:
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(service.ingest_email, [raw] * 8))
        assert sum(r["duplicate"] for r in results) == 7
        assert len({r["email_id"] for r in results}) == 1
        assert calls == [raw]
    finally:
        service.close()


def test_service_folder_ingest_skips_duplicates_and_survives_bad_files(tmp_path):
    folder = tmp_path / "emls"
    folder.mkdir()
    safe = (SAMPLES / "08_safe_plain.eml").read_bytes()
    (folder / "a.eml").write_bytes(safe)
    (folder / "b.eml").write_bytes(safe)
    (folder / "broken.eml").write_bytes(b"not an email")

    service = QRakshakService(db_path=tmp_path / "folder.db")
    try:
        out = service.ingest_email_folder(folder)
        assert out["summary"] == {
            "total": 3,
            "ok": 1,
            "duplicate": 1,
            "error": 1,
            "high_risk": 0,
        }
        statuses = {row["file"]: row["status"] for row in out["files"]}
        assert statuses == {"a.eml": "ok", "b.eml": "duplicate", "broken.eml": "error"}
    finally:
        service.close()


def test_service_full_correlation_timeline_and_analytics(tmp_path):
    expected = json.loads(
        (MODULE_C_DATA / "expected_alerts.json").read_text(encoding="utf-8")
    )
    service = QRakshakService(db_path=tmp_path / "full.db")
    try:
        ingested = service.ingest_email(_high_risk_email())
        assert ingested["risk_level"] == "HIGH"

        login_results = service.process_login_events(ANOMALY_LOGINS, NORMAL_LOGINS)
        assert len(login_results) == 14
        assert sum(r["status"] == "LOGIN ALERT" for r in login_results) == 6
        assert len(service.list_login_events()) == 14

        correlations = service.correlate_stored()
        by_login = {c["login_event_id"]: c for c in correlations}
        assert set(by_login) == {
            "SCEN_IT_01",
            "SCEN_ALL_01",
            "SCEN_VPN_SIM_01",
            "SCEN_CORR_71H",
            "SCEN_CORR_72H",
            "SCEN_CORR_73H",
        }

        it = by_login["SCEN_IT_01"]
        assert it["status"] == "Possible cross-channel correlation"
        assert it["time_difference_hours"] == 25.5
        assert it["confidence_score"] == 64.58
        assert it["evidence"]["email"]["event_id"] == ingested["email_id"]
        assert it["evidence"]["email"]["risk"] == "HIGH"
        assert it["evidence"]["login"]["signals"] == ["New device", "Impossible travel"]

        assert by_login["SCEN_CORR_71H"]["status"] == "Possible cross-channel correlation"
        assert by_login["SCEN_CORR_71H"]["confidence_score"] == 1.39
        assert by_login["SCEN_CORR_72H"]["status"] == "Possible cross-channel correlation"
        assert by_login["SCEN_CORR_72H"]["confidence_score"] == 0.0
        assert by_login["SCEN_CORR_73H"]["status"] == "No correlation: Outside 72-hour window"

        possible = service.list_correlations(only_possible=True)
        assert len(possible) == 5

        timeline = service.build_timeline()
        assert timeline["total_events"] == 16  # 1 email + 1 URL + 14 login results
        entries = timeline["timeline"]
        email_idx = next(i for i, e in enumerate(entries) if e["event_id"] == ingested["email_id"])
        url_idx = next(i for i, e in enumerate(entries) if e["event_id"].endswith("-URL-1"))
        login_idx = next(i for i, e in enumerate(entries) if e["event_id"] == "SCEN_IT_01")
        assert email_idx < url_idx < login_idx
        assert entries[login_idx]["risk_level"] == "LOGIN ALERT"
        json.dumps(timeline)

        rahul_timeline = service.build_timeline(user_id="rahul@example.com")
        assert rahul_timeline["total_events"] == 1
        assert rahul_timeline["timeline"][0]["event_id"] == "SCEN_INSUFF_01"

        assert service.analytics() == expected["expected_analytics"]
        assert service.email_risk_summary() == {"LOW": 0, "MEDIUM": 0, "HIGH": 1}
    finally:
        service.close()


# ---------- FastAPI JSON backend + local URL checker UI ----------


@pytest.mark.enable_socket
def test_startup_preloads_once_and_preserves_url_results(monkeypatch):
    import joblib
    from fastapi.testclient import TestClient
    from app import create_app
    from module_b.url_analyzer import URLAnalyzer

    fixtures = json.loads((ROOT / "sample_data/module_b/url_fixtures.json").read_text("utf8"))
    requests = [{k: f[k] for k in ("url", "email_id", "user_id")} for f in fixtures]
    lazy = URLAnalyzer()
    expected = [lazy.analyze(**payload) for payload in requests]
    loads = []
    load = joblib.load

    def track_load(path):
        loads.append(Path(path).name)
        return load(path)

    monkeypatch.setattr(joblib, "load", track_load)
    app = create_app(":memory:")
    assert loads == []
    with TestClient(app) as client:
        assert loads == ["vectorizer.joblib", "model.joblib"]
        assert client.get("/health").raise_for_status().json()["ml_ready"] is True
        assert client.get("/api/emails").json()["emails"] == []
        for payload, baseline in zip(requests, expected):
            actual = client.post("/api/url/analyze", json=payload).raise_for_status().json()
            del actual["timestamp"], baseline["timestamp"]
            assert actual == baseline, payload
        email = client.post("/api/emails/analyze", content=_high_risk_email()).raise_for_status().json()
        assert email["risk_level"] == "HIGH"
        assert loads == ["vectorizer.joblib", "model.joblib"]


@pytest.mark.enable_socket
@pytest.mark.parametrize("failure", ["missing", "incompatible"])
def test_preload_failure_reports_degraded_health(tmp_path, failure):
    import joblib
    from fastapi.testclient import TestClient
    from app import create_app
    from module_b.url_analyzer import URLAnalyzer

    if failure == "incompatible":
        # Valid serialized objects that cannot perform inference.
        joblib.dump({}, tmp_path / "vectorizer.joblib")
        joblib.dump({}, tmp_path / "model.joblib")
    with TestClient(create_app(":memory:", url_analyzer=URLAnalyzer(tmp_path))) as client:
        health = client.get("/health")
        assert health.status_code == 503
        assert health.json()["status"] == "degraded"
        assert health.json()["ml_ready"] is False
        result = client.post("/api/url/analyze", json={"url": "https://example.org/"}).json()
        assert result["error"].startswith("missing_model_artifact:")
        assert result["ml_probability"] is None and result["final_score"] is None
        assert result["risk_level"] is None and result["manual_review"] is True
        assert client.get("/api/logins").json() == {"logins": []}


@pytest.mark.enable_socket
def test_api_login_correction_removes_only_affected_correlations():
    from fastapi.testclient import TestClient
    from app import create_app

    rows = {e["login_id"]: e for e in _csv_records(ANOMALY_LOGINS)}
    history = _csv_records(NORMAL_LOGINS)
    alert = rows["SCEN_IT_01"]
    other = rows["SCEN_ALL_01"]

    with TestClient(create_app(":memory:")) as client:
        def analyze(*events):
            client.post("/api/logins/analyze", json={"events": events, "history": history}).raise_for_status()

        def stored_ids():
            saved = client.get("/api/correlations").raise_for_status().json()["correlations"]
            return {pair["login_event_id"] for pair in saved}

        client.post("/api/emails", content=_high_risk_email()).raise_for_status()
        analyze(alert, other)
        assert client.post("/api/correlations/run").json()["possible_count"] == 2
        analyze(alert)  # Identical retry must preserve an existing match.
        assert stored_ids() == {"SCEN_IT_01", "SCEN_ALL_01"}

        analyze({**rows["SCEN_NORM_01"], "login_id": alert["login_id"]})
        assert stored_ids() == {"SCEN_ALL_01"}
        assert client.post("/api/correlations/run").json()["possible_count"] == 1
        assert stored_ids() == {"SCEN_ALL_01"}

        # An alert can remain an alert while the evidence and window outcome change.
        analyze({**rows["SCEN_CORR_73H"], "login_id": other["login_id"]})
        assert stored_ids() == set()
        run = client.post("/api/correlations/run").json()
        assert run["possible_count"] == 0
        assert run["results"][0]["time_difference_hours"] == 73
        assert client.get("/api/correlations").json()["correlations"] == run["results"]
        assert client.get("/api/correlations?only_possible=true").json()["correlations"] == []


def test_full_refresh_clears_stale_pairs_even_with_no_candidates():
    service = QRakshakService(":memory:")
    try:
        stale = {"email_event_id": "E", "login_event_id": "L",
                 "status": "Possible cross-channel correlation"}
        service.db.save_correlations([stale])
        # A partial run has no authority to remove other stored pairs.
        assert service.correlate_events([], []) == []
        assert service.list_correlations() == [stale]
        assert service.correlate_stored() == []
        assert service.list_correlations() == []
    finally:
        service.close()


def test_failed_full_refresh_preserves_previous_results(monkeypatch):
    from integration import pipeline

    service = QRakshakService(":memory:")
    try:
        previous = {"email_event_id": "E", "login_event_id": "L"}
        service.db.save_correlations([previous])
        invalid = [{"email_event_id": "new", "login_event_id": "L"},
                   {**previous, "unserializable": object()}]
        monkeypatch.setattr(pipeline, "correlate_events", lambda *args, **kwargs: invalid)
        with pytest.raises(TypeError, match="JSON serializable"):
            service.correlate_stored()
        assert service.list_correlations() == [previous]
    finally:
        service.close()


@pytest.mark.enable_socket
def test_api_missing_login_id_persists_correlation_on_retry():
    from fastapi.testclient import TestClient
    from app import create_app

    alert = next(e for e in _csv_records(ANOMALY_LOGINS) if e["login_id"] == "SCEN_IT_01")
    del alert["login_id"]
    payload = {"events": [alert], "history": _csv_records(NORMAL_LOGINS)}
    with TestClient(create_app(":memory:")) as client:
        client.post("/api/emails", content=_high_risk_email()).raise_for_status()
        for _ in range(2):
            body = client.post("/api/logins/analyze", json=payload).raise_for_status().json()
            login, = body["alerts"]
            login_id = login["login_id"]
            assert login_id and login_id.startswith("LOGIN-AUTO-")
            assert login["event_id"] == login_id
            assert client.get("/api/logins").json()["logins"] == body["results"] == [login]
            run = client.post("/api/correlations/run", json={}).raise_for_status().json()
            assert run["possible_count"] == 1
            pair, = run["results"]
            assert pair["login_event_id"] == pair["evidence"]["login"]["event_id"] == login_id
            assert client.get("/api/correlations?only_possible=true").json()["correlations"] == [pair]
            assert any(e["event_id"] == login_id for e in client.get("/api/timeline").json()["timeline"])

        alert.update(login_id="  ", event_id="SUPPLIED-ID")
        explicit = client.post("/api/logins/analyze", json=payload).json()["alerts"][0]
        assert explicit["login_id"] == explicit["event_id"] == "SUPPLIED-ID"


@pytest.mark.enable_socket  # Windows asyncio self-pipe needs socketpair; requests stay in-process
def test_api_backend_end_to_end(tmp_path):
    from fastapi.testclient import TestClient

    from app import create_app

    client = TestClient(create_app(db_path=str(tmp_path / "api.db")))

    assert client.get("/health").json()["status"] == "ok"

    raw = _high_risk_email(message_id="<api-test@demo.example>")
    analyzed = client.post("/api/emails/analyze", content=raw)
    assert analyzed.status_code == 200
    analyzed_body = analyzed.json()
    assert analyzed_body["risk_level"] == "HIGH"
    assert len(analyzed_body["url_analyses"]) == 1
    # /analyze must not persist
    assert client.get("/api/emails").json()["emails"] == []

    assert client.post("/api/emails", content=b"not an email").status_code == 400

    first = client.post("/api/emails", content=raw)
    assert first.status_code == 200
    assert first.json()["duplicate"] is False
    second = client.post("/api/emails", content=raw).json()
    assert second["duplicate"] is True
    assert second["email_id"] == analyzed_body["email_id"]

    emails = client.get("/api/emails").json()["emails"]
    assert len(emails) == 1 and emails[0]["email_id"] == analyzed_body["email_id"]
    detail = client.get(f"/api/emails/{analyzed_body['email_id']}")
    assert detail.status_code == 200 and detail.json()["risk_level"] == "HIGH"
    assert client.get("/api/emails/DOES-NOT-EXIST").status_code == 404

    history = _csv_records(NORMAL_LOGINS)
    events = _csv_records(ANOMALY_LOGINS)
    login_response = client.post(
        "/api/logins/analyze", json={"events": events, "history": history}
    )
    assert login_response.status_code == 200
    login_body = login_response.json()
    assert len(login_body["results"]) == 14
    assert len(login_body["alerts"]) == 6
    stored_logins = client.get("/api/logins").json()["logins"]
    assert stored_logins == login_body["results"]
    assert [
        row["login_id"] for row in stored_logins
        if "vpn_location_change_review" in row["review_flags"]
    ] == ["SCEN_VPN_SIM_01"]

    assert client.post("/api/logins/analyze", json={"events": []}).status_code == 422
    assert client.post("/api/logins/analyze", json={"history": []}).status_code == 422
    assert client.post("/api/correlations/run", json={"window_hours": 0}).status_code == 422

    corr_response = client.post("/api/correlations/run", json={"window_hours": 72.0})
    assert corr_response.status_code == 200
    corr_body = corr_response.json()
    assert corr_body["possible_count"] == 5
    possible_ids = {
        r["login_event_id"]
        for r in corr_body["results"]
        if r["status"] == "Possible cross-channel correlation"
    }
    assert possible_ids == {
        "SCEN_IT_01",
        "SCEN_ALL_01",
        "SCEN_VPN_SIM_01",
        "SCEN_CORR_71H",
        "SCEN_CORR_72H",
    }
    assert any(
        r["login_event_id"] == "SCEN_CORR_73H"
        and r["status"] == "No correlation: Outside 72-hour window"
        for r in corr_body["results"]
    )
    stored = client.get("/api/correlations", params={"only_possible": True}).json()
    assert len(stored["correlations"]) == 5

    timeline = client.get("/api/timeline").json()
    assert timeline["total_events"] == 16  # email + URL + 14 login results
    assert timeline["valid_timestamp_count"] == 14
    assert timeline["missing_timestamp_count"] == 2
    assert timeline["timeline"][0]["event_id"] == analyzed_body["email_id"]

    analytics = client.get("/api/analytics").json()
    assert analytics["total_incidents"] == 14
    assert analytics["incidents_by_severity"] == {"LOGIN ALERT": 6, "NO LOGIN ALERT": 8}
    assert analytics["emails_by_risk"] == {"LOW": 0, "MEDIUM": 0, "HIGH": 1}

    rahul = client.get("/api/timeline", params={"user_id": "rahul@example.com"}).json()
    assert rahul["total_events"] == 1


URL_RESULT_KEYS = {
    "email_id",
    "user_id",
    "url",
    "resolved_url",
    "ml_probability",
    "rule_score",
    "final_score",
    "risk_level",
    "manual_review",
    "reasons",
    "timestamp",
    "error",
}


@pytest.mark.enable_socket  # Windows asyncio self-pipe needs socketpair; requests stay in-process
def test_url_checker_ui_serves_offline_static_assets(tmp_path):
    from fastapi.testclient import TestClient

    from app import create_app

    client = TestClient(create_app(db_path=str(tmp_path / "ui.db")))

    page = client.get("/")
    assert page.status_code == 200
    assert page.headers["content-type"].startswith("text/html")
    assert "URL Risk Checker" in page.text
    assert 'id="url-form"' in page.text
    assert 'id="url-input"' in page.text
    assert 'id="results"' in page.text
    assert "/static/styles.css" in page.text
    assert "/static/app.js" in page.text
    # Offline UI: no external stylesheet/script/font links.
    assert 'src="http' not in page.text
    assert 'href="http' not in page.text

    css = client.get("/static/styles.css")
    assert css.status_code == 200
    assert css.headers["content-type"].startswith("text/css")
    assert ".verdict-card" in css.text
    assert "prefers-reduced-motion" in css.text
    assert "http://" not in css.text and "https://" not in css.text
    assert "@import" not in css.text

    js = client.get("/static/app.js")
    assert js.status_code == 200
    assert "javascript" in js.headers["content-type"]
    assert "fetch('/api/url/analyze'" in js.text
    # Untrusted URL/reasons must be rendered as text, never as markup.
    assert "innerHTML" not in js.text
    assert "textContent" in js.text
    # Workspace calls use local endpoints.
    assert 'fetch("http' not in js.text and "fetch('http" not in js.text

    assert client.get("/docs").status_code == 200


@pytest.mark.enable_socket
def test_scan_center_files_examples_and_import():
    from io import BytesIO
    from fastapi.testclient import TestClient
    from app import create_app
    import qrcode

    with TestClient(create_app(":memory:")) as client:
        examples = client.get("/api/scans/examples").raise_for_status().json()
        assert {e["type"] for e in examples} == {"URL", "Email", "QR code"}
        assert client.get("/api/emails").json()["emails"] == []
        assert client.get("/api/timeline").json()["total_events"] == 0
        for value, kind in [
            ("https://www.python.org", "URL"),
            ("upi://pay?pa=demo@example&am=5&cu=INR", "UPI"),
            ("<b>plain text</b>", "Text"),
        ]:
            image = BytesIO()
            qrcode.make(value).save(image, format="PNG")
            code, = client.post("/api/qr/analyze", content=image.getvalue()).raise_for_status().json()
            assert code["kind"] == kind and code["payload"] == value
            if kind == "URL":
                assert code["risk_level"] == "LOW"
            if kind == "UPI":
                assert code["upi"]["vpa"] == "demo@example" and code["risk_level"] == "MEDIUM"
        assert client.post("/api/qr/analyze", content=b"invalid").status_code == 400
        history = NORMAL_LOGINS.read_text(encoding="utf8")
        events = ANOMALY_LOGINS.read_text(encoding="utf8")
        for invalid in ["", "other,columns\na,b", "timestamp,user_id\nnow,"]:
            assert client.post("/api/logins/import", json={"events": invalid, "history": history}).status_code == 400
        assert client.get("/api/logins").json()["logins"] == []
        imported = client.post("/api/logins/import", json={"events": events, "history": history})
        assert len(imported.raise_for_status().json()["alerts"]) == 6
        assert len(client.get("/api/logins").json()["logins"]) == 14


@pytest.mark.enable_socket  # Windows asyncio self-pipe needs socketpair; requests stay in-process
def test_api_url_analyze_contract_results_and_errors(tmp_path):
    from fastapi.testclient import TestClient

    from app import create_app

    client = TestClient(create_app(db_path=str(tmp_path / "url.db")))

    high = client.post(
        "/api/url/analyze", json={"url": "http://sbi-kyc-update.xyz/login?verify=pan"}
    )
    assert high.status_code == 200
    high_body = high.json()
    assert set(high_body) == URL_RESULT_KEYS
    assert high_body["risk_level"] == "HIGH"
    assert high_body["error"] is None
    assert high_body["email_id"] is None and high_body["user_id"] is None
    assert isinstance(high_body["ml_probability"], float)
    assert high_body["final_score"] >= 0.9
    assert isinstance(high_body["reasons"], list) and high_body["reasons"]

    # Known short link resolves through the offline map (no network).
    resolved = client.post(
        "/api/url/analyze",
        json={"url": "https://bit.ly/qr-demo-sbi-kyc", "email_id": "E-1", "user_id": "Asha@Example.com"},
    ).json()
    assert set(resolved) == URL_RESULT_KEYS
    assert resolved["resolved_url"] == "http://sbi-kyc-update.xyz/login?verify=account"
    assert resolved["risk_level"] == "HIGH"
    assert resolved["email_id"] == "E-1"
    assert resolved["user_id"] == "asha@example.com"

    # Unknown short link can never be LOW and is flagged for manual review.
    unknown = client.post(
        "/api/url/analyze", json={"url": "https://bit.ly/unmapped-mystery-qr-999"}
    ).json()
    assert unknown["manual_review"] is True
    assert unknown["risk_level"] in {"HIGH", "MEDIUM"}

    low = client.post(
        "/api/url/analyze", json={"url": "https://www.wikipedia.org/wiki/QR_code"}
    ).json()
    assert low["risk_level"] == "LOW"
    assert low["error"] is None

    # Malformed input is a controlled 200 result with null scores (not a crash).
    for bad_url in ("not a url", ""):
        bad = client.post("/api/url/analyze", json={"url": bad_url})
        assert bad.status_code == 200
        bad_body = bad.json()
        assert set(bad_body) == URL_RESULT_KEYS
        assert bad_body["risk_level"] is None
        assert bad_body["ml_probability"] is None
        assert bad_body["rule_score"] is None
        assert bad_body["final_score"] is None
        assert bad_body["manual_review"] is True
        assert bad_body["error"].startswith("invalid_url:")
        assert bad_body["reasons"]

    assert client.post("/api/url/analyze", json={}).status_code == 422
    assert client.post("/api/url/analyze", json={"url": 123}).status_code == 422

    # URL checks are stateless: nothing was persisted alongside the UI/database.
    assert client.get("/api/emails").json()["emails"] == []
    assert client.get("/api/logins").json()["logins"] == []
    assert client.get("/api/correlations").json()["correlations"] == []


def test_database_in_memory_roundtrip():
    db = QRakshakDatabase(":memory:")
    try:
        result = analyze_email((SAMPLES / "09_safe_link.eml").read_bytes())
        assert db.save_email_analysis(result) is True
        assert db.save_email_analysis(result) is False
        assert db.get_email(result["email_id"])["risk_level"] == "LOW"
        assert db.known_email_ids() == {result["email_id"]}
        db.save_login_events(
            [
                {
                    "event_id": "L1",
                    "user_id": "asha@example.com",
                    "timestamp": "2026-12-29T10:30:00Z",
                    "status": "LOGIN ALERT",
                    "signal_count": 2,
                }
            ]
        )
        assert db.list_login_events()[0]["event_id"] == "L1"
        db.save_correlations(
            [
                {
                    "email_event_id": result["email_id"],
                    "login_event_id": "L1",
                    "user_id": "asha@example.com",
                    "status": "No correlation: Email is not high risk",
                    "confidence_score": None,
                }
            ]
        )
        assert len(db.list_correlations()) == 1
        assert db.list_correlations(only_possible=True) == []
    finally:
        db.close()


def test_linkless_phishing_email_escalated_by_text_analyzer():
    msg = EmailMessage()
    msg["From"] = "SBI Security <alert@sbi-verify-help.xyz>"
    msg["To"] = "asha@example.com"
    msg["Subject"] = "URGENT: Final warning - SBI account suspended"
    msg["Date"] = "Mon, 28 Dec 2026 09:00:00 +0000"
    msg["Message-ID"] = "<linkless-phish@demo.example>"
    msg.set_content(
        "Your SBI account is on hold due to pending KYC. "
        "Share your OTP immediately within 30 minutes to avoid suspension."
    )
    result = analyze_email(msg.as_bytes())
    assert result["url_analyses"] == []
    assert result["text_analysis"]["risk_level"] == "HIGH"
    assert result["risk_level"] == "HIGH"
    assert result["risk_score"] >= 0.70
    assert any("message text:" in ind for ind in result["indicators"])


@pytest.mark.enable_socket  # Windows asyncio self-pipe needs socketpair; requests stay in-process
def test_malformed_and_chrome_url_do_not_crash_pipeline_or_api(tmp_path):
    from fastapi.testclient import TestClient
    from app import create_app

    msg = EmailMessage()
    msg["From"] = "sender@example.com"
    msg["To"] = "asha@example.com"
    msg["Subject"] = "Check link"
    msg["Date"] = "Mon, 28 Dec 2026 09:00:00 +0000"
    msg["Message-ID"] = "<chrome-url@demo.example>"
    msg.set_content("Open chrome://settings to review browser config.")
    result = analyze_email(msg.as_bytes())
    assert result["risk_level"] == "LOW"
    assert result["text_analysis"]["risk_level"] == "LOW"

    with TestClient(create_app(db_path=str(tmp_path / "chrome.db"))) as client:
        for bad in ("chrome://settings", "  chrome://settings  ", "about:blank", "javascript:alert(1)"):
            resp = client.post("/api/url/analyze", json={"url": bad})
            assert resp.status_code == 200
            body = resp.json()
            assert body["ml_probability"] is None
            assert body["rule_score"] is None
            assert body["final_score"] is None
            assert body["risk_level"] is None
            assert body["manual_review"] is True
            assert body["error"].startswith("invalid_url:")


def test_fz1_pdf_qr_correlation_uses_module_a_timestamp_and_safe_emails_zero_incidents():
    pdf_qr = analyze_email((SAMPLES / "02_qr_in_pdf.eml").read_bytes())
    assert pdf_qr["risk_level"] == "HIGH"
    assert pdf_qr["email_event"]["timestamp"] == "2026-12-29T04:30:00Z"
    assert pdf_qr["email_event"]["timestamp"] != pdf_qr["url_analyses"][0]["timestamp"]

    safe_plain = analyze_email((SAMPLES / "08_safe_plain.eml").read_bytes())
    safe_qr = analyze_email((SAMPLES / "10_safe_qr.eml").read_bytes())
    assert safe_plain["risk_level"] == "LOW"
    assert safe_qr["risk_level"] == "LOW"

    matching_login = [
        {
            "event_id": "LOGIN-DEMO-01",
            "user_id": "asha@demo.example",
            "timestamp": "2026-12-29T10:30:00Z",
            "status": "LOGIN ALERT",
        }
    ]
    phish_pairs = correlate_events([pdf_qr], matching_login)
    assert len(phish_pairs) == 1
    assert phish_pairs[0]["status"] == "Possible cross-channel correlation"
    assert phish_pairs[0]["time_difference_hours"] == 6.0

    safe_pairs = correlate_events([safe_plain, safe_qr], matching_login)
    assert safe_pairs == []

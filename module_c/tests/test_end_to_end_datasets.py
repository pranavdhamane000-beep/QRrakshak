import json
from pathlib import Path

from module_c.analytics import compute_incident_analytics
from module_c.correlation import check_correlation
from module_c.login_engine import analyze_login_events
from module_c.login_reader import load_login_logs
from module_c.timeline import build_incident_timeline

DATA_DIR = Path("sample_data/module_c")
NORMAL_LOGINS_CSV = DATA_DIR / "normal_logins.csv"
ANOMALY_LOGINS_CSV = DATA_DIR / "test_logins_anomalies.csv"
EMAIL_EVENTS_JSON = DATA_DIR / "test_email_events.json"
MULTICHANNEL_JSON = DATA_DIR / "test_multichannel_events.json"
EXPECTED_ALERTS_JSON = DATA_DIR / "expected_alerts.json"


def test_end_to_end_login_scenarios_against_fixtures():
    anomaly_df = load_login_logs(ANOMALY_LOGINS_CSV)
    results = analyze_login_events(anomaly_df, NORMAL_LOGINS_CSV)

    expected = json.loads(EXPECTED_ALERTS_JSON.read_text(encoding="utf-8"))
    by_id = {row["event_id"]: row for row in results}

    for scen in expected["login_scenarios"]:
        sid = scen["scenario_id"]
        assert sid in by_id
        actual = by_id[sid]
        assert actual["signals"] == scen["expected_signals"], f"Mismatch for {sid}"
        assert actual["status"] == scen["expected_alert_status"], f"Mismatch for {sid}"
        assert actual["baseline_status"] == scen["expected_baseline_status"], f"Mismatch for {sid}"
        assert actual["review_flags"] == scen["expected_review_flags"], f"Mismatch for {sid}"
        json.dumps(actual)


def test_end_to_end_cross_channel_correlation_from_datasets():
    anomaly_df = load_login_logs(ANOMALY_LOGINS_CSV)
    login_results = {
        row["event_id"]: row
        for row in analyze_login_events(anomaly_df, NORMAL_LOGINS_CSV)
    }
    emails = {
        ev["event_id"]: ev
        for ev in json.loads(EMAIL_EVENTS_JSON.read_text(encoding="utf-8"))
    }

    high_email = emails["EMAIL_HIGH_01"]
    med_email = emails["EMAIL_MED_01"]
    other_email = emails["EMAIL_OTHER_USER"]

    # High-risk same-user correlation (SCEN_IT_01 is 25.5h after EMAIL_HIGH_01)
    corr_valid = check_correlation(high_email, login_results["SCEN_IT_01"])
    assert corr_valid["status"] == "Possible cross-channel correlation"
    assert corr_valid["email_event_id"] == "EMAIL_HIGH_01"
    assert corr_valid["login_event_id"] == "SCEN_IT_01"
    assert corr_valid["evidence"]["login"]["signals"] == ["New device", "Impossible travel"]

    # Medium-risk email rejected
    corr_med = check_correlation(med_email, login_results["SCEN_IT_01"])
    assert corr_med["status"] == "No correlation: Email is not high risk"

    # Different user rejected
    corr_diff = check_correlation(other_email, login_results["SCEN_IT_01"])
    assert corr_diff["status"] == "No correlation: Different users"

    # 71h, 72h, and 73h boundaries
    corr_71 = check_correlation(high_email, login_results["SCEN_CORR_71H"])
    assert corr_71["status"] == "Possible cross-channel correlation"
    assert corr_71["time_difference_hours"] == 71.0
    assert corr_71["confidence_score"] == 1.39

    corr_72 = check_correlation(high_email, login_results["SCEN_CORR_72H"])
    assert corr_72["status"] == "Possible cross-channel correlation"
    assert corr_72["time_difference_hours"] == 72.0
    assert corr_72["confidence_score"] == 0.0

    corr_73 = check_correlation(high_email, login_results["SCEN_CORR_73H"])
    assert corr_73["status"] == "No correlation: Outside 72-hour window"


def test_end_to_end_multichannel_timeline_and_analytics():
    anomaly_df = load_login_logs(ANOMALY_LOGINS_CSV)
    login_results = analyze_login_events(anomaly_df, NORMAL_LOGINS_CSV)
    emails = json.loads(EMAIL_EVENTS_JSON.read_text(encoding="utf-8"))
    multichannel = json.loads(MULTICHANNEL_JSON.read_text(encoding="utf-8"))
    expected = json.loads(EXPECTED_ALERTS_JSON.read_text(encoding="utf-8"))

    timeline = build_incident_timeline(
        email_events=[emails[0]],
        qr_events=multichannel["qr_events"],
        url_events=multichannel["url_events"],
        login_events=[r for r in login_results if r["event_id"] in {"SCEN_IT_01", "SCEN_MISSING_TS"}],
    )
    assert timeline["total_events"] == 6
    assert timeline["valid_timestamp_count"] == 4
    assert timeline["missing_timestamp_count"] == 2
    assert [e["event_id"] for e in timeline["timeline"][:4]] == [
        "EMAIL_HIGH_01",
        "QR_SYN_01",
        "URL_SYN_01",
        "SCEN_IT_01",
    ]
    assert {e["event_id"] for e in timeline["timeline"][4:]} == {
        "URL_SYN_MISSING_TS",
        "SCEN_MISSING_TS",
    }

    analytics = compute_incident_analytics(login_results)
    assert analytics == expected["expected_analytics"]
    json.dumps(timeline)
    json.dumps(analytics)

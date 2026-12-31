import json

import pytest

from module_c.login_engine import analyze_login_event, analyze_login_events

HISTORY_CSV = "sample_data/module_c/normal_logins.csv"


def test_normal_login():
    event = {
        "login_id": "SYN_NORM_01",
        "user_id": "asha@example.com",
        "timestamp": "2026-12-30T09:00:00Z",
        "latitude": 18.5204,
        "longitude": 73.8567,
        "device_id": "DEVICE001",
        "ip_address": "192.168.1.10",
        "mfa_attempts": 1,
    }
    res = analyze_login_event(event, HISTORY_CSV)
    assert res["status"] == "NO LOGIN ALERT"
    assert res["signal_count"] == 0
    assert res["signals"] == []
    assert res["baseline_status"] == "sufficient"
    assert res["review_flags"] == []
    json.dumps(res)


def test_single_signals_below_threshold():
    # New device only
    new_dev = {
        "login_id": "SYN_DEV_01",
        "user_id": "asha@example.com",
        "timestamp": "2026-12-30T09:00:00Z",
        "latitude": 18.5204,
        "longitude": 73.8567,
        "device_id": "DEVICE999",
        "mfa_attempts": 1,
    }
    res_dev = analyze_login_event(new_dev, HISTORY_CSV)
    assert res_dev["signals"] == ["New device"]
    assert res_dev["status"] == "NO LOGIN ALERT"

    # Unusual hour only
    unusual_hr = {
        "login_id": "SYN_HR_01",
        "user_id": "asha@example.com",
        "timestamp": "2026-12-30T03:00:00Z",
        "latitude": 18.5204,
        "longitude": 73.8567,
        "device_id": "DEVICE001",
        "mfa_attempts": 1,
    }
    res_hr = analyze_login_event(unusual_hr, HISTORY_CSV)
    assert res_hr["signals"] == ["Unusual login hour"]
    assert res_hr["status"] == "NO LOGIN ALERT"

    # MFA fatigue only
    mfa_only = {
        "login_id": "SYN_MFA_01",
        "user_id": "asha@example.com",
        "timestamp": "2026-12-30T09:00:00Z",
        "latitude": 18.5204,
        "longitude": 73.8567,
        "device_id": "DEVICE001",
        "mfa_attempts": 4,
    }
    res_mfa = analyze_login_event(mfa_only, HISTORY_CSV)
    assert res_mfa["signals"] == ["Repeated MFA attempts"]
    assert res_mfa["status"] == "NO LOGIN ALERT"


def test_impossible_travel_and_two_signal_alert():
    # Asha's last login in CSV is 2026-12-29T10:00:00Z at Pune (18.5204, 73.8567)
    # 0.5 hours later at Delhi (28.6139, 77.2090) during usual hour 10 -> Impossible travel + New device (2 signals)
    event = {
        "login_id": "SYN_IT_01",
        "user_id": "asha@example.com",
        "timestamp": "2026-12-29T10:30:00Z",
        "latitude": 28.6139,
        "longitude": 77.2090,
        "device_id": "DEVICE999",
        "mfa_attempts": 1,
    }
    res = analyze_login_event(event, HISTORY_CSV)
    assert "Impossible travel" in res["signals"]
    assert "New device" in res["signals"]
    assert res["signal_count"] == 2
    assert res["status"] == "LOGIN ALERT"
    assert res["evidence"]["previous_login_id"] == "LOGIN005"
    assert res["evidence"]["distance_km"] > 1000
    assert res["evidence"]["speed_kmh"] > 900


def test_three_and_four_signals_with_evidence_preservation():
    event = {
        "login_id": "SYN_ALL_01",
        "user_id": "asha@example.com",
        "timestamp": "2026-12-29T11:00:00Z",  # 11 UTC is unusual for Asha (usual: 9, 10, 13) + 1h from LOGIN005
        "latitude": 28.6139,
        "longitude": 77.2090,
        "device_id": "DEVICE999",
        "ip_address": "203.0.113.99",
        "mfa_attempts": 5,
    }
    res = analyze_login_event(event, HISTORY_CSV)
    assert res["event_id"] == "SYN_ALL_01"
    assert res["user_id"] == "asha@example.com"
    assert res["timestamp"] == "2026-12-29T11:00:00Z"
    assert res["signal_count"] == 4
    assert res["status"] == "LOGIN ALERT"
    assert res["evidence"]["device_id"] == "DEVICE999"
    assert res["evidence"]["ip_address"] == "203.0.113.99"
    assert res["evidence"]["mfa_attempts"] == 5
    json.dumps(res)


def test_insufficient_baseline():
    # rahul@example.com has only 2 logins in normal_logins.csv (< provisional min 3)
    event = {
        "login_id": "SYN_INSUFF_01",
        "user_id": "rahul@example.com",
        "timestamp": "2026-12-30T03:00:00Z",
        "latitude": 19.0760,
        "longitude": 72.8777,
        "device_id": "DEVICE999",
        "mfa_attempts": 1,
    }
    res = analyze_login_event(event, HISTORY_CSV)
    assert res["baseline_status"] == "insufficient_baseline"
    assert "insufficient_baseline" in res["review_flags"]
    assert res["signal_reasons"]["new_device"] == "Insufficient baseline"
    assert res["signal_reasons"]["unusual_hour"] == "Insufficient baseline"
    assert res["status"] == "NO LOGIN ALERT"


def test_missing_invalid_fields_and_timezone_ambiguity():
    event = {
        "login_id": "SYN_BAD_01",
        "user_id": "asha@example.com",
        "timestamp": "2026-12-30T03:00:00",  # naive timestamp -> ambiguous
        "latitude": None,
        "longitude": "invalid",
        "device_id": None,
        "mfa_attempts": None,
    }
    res = analyze_login_event(event, HISTORY_CSV)
    assert "timezone_ambiguity_review" in res["review_flags"]
    assert res["timestamp"] is None
    assert res["signal_reasons"]["new_device"] == "Invalid device_id"
    assert res["signal_reasons"]["mfa_fatigue"] == "Invalid MFA attempts"
    json.dumps(res)


@pytest.mark.parametrize("field", ["is_vpn", "vpn_suspected", "proxy_or_vpn"])
def test_vpn_flags_require_an_explicit_positive_value(field):
    # Keep the device and location unchanged to isolate the explicit VPN hint.
    normal = {
        "user_id": "asha@example.com",
        "timestamp": "2026-12-30T09:00:00Z",
        "latitude": 18.5204,
        "longitude": 73.8567,
        "device_id": "DEVICE001",
        "mfa_attempts": 1,
        "is_vpn": "False",
    }
    negatives = [False, "False", "  fALse ", 0, "0", "no", "off", "", None, float("nan"), "unknown"]
    positives = [True, "True", "  tRUe ", 1, 1.0, "1", "YES", "on"]
    events = [{**normal, field: value} for value in negatives + positives]
    results = analyze_login_events(events, HISTORY_CSV)
    for value, result in zip(negatives, results):
        assert result["review_flags"] == [], value
        assert result["evidence"]["notes"] == [], value
    for value, result in zip(positives, results[len(negatives):]):
        assert result["review_flags"] == ["vpn_location_change_review"], value


def test_vpn_related_review_flag():
    # Known device + location change triggers advisory VPN review flag without claiming VPN detection
    event = {
        "login_id": "SYN_VPN_01",
        "user_id": "asha@example.com",
        "timestamp": "2026-12-29T11:00:00Z",
        "latitude": 28.6139,
        "longitude": 77.2090,
        "device_id": "DEVICE001",
        "mfa_attempts": 1,
        "is_vpn": True,
    }
    res = analyze_login_event(event, HISTORY_CSV)
    assert "vpn_location_change_review" in res["review_flags"]
    assert any("not definitive VPN detection" in note for note in res["evidence"]["notes"])
    changed_location = analyze_login_event({**event, "is_vpn": "False"}, HISTORY_CSV)
    assert "vpn_location_change_review" in changed_location["review_flags"]


def test_analyze_login_events_batch():
    events = [
        {
            "login_id": "SYN_B1",
            "user_id": "asha@example.com",
            "timestamp": "2026-12-30T09:00:00Z",
            "latitude": 18.5204,
            "longitude": 73.8567,
            "device_id": "DEVICE001",
            "mfa_attempts": 1,
        },
        {
            "login_id": "SYN_B2",
            "user_id": "asha@example.com",
            "timestamp": "2026-12-30T03:00:00Z",
            "latitude": 18.5204,
            "longitude": 73.8567,
            "device_id": "DEVICE999",
            "mfa_attempts": 3,
        },
    ]
    results = analyze_login_events(events, HISTORY_CSV)
    assert len(results) == 2
    assert results[0]["status"] == "NO LOGIN ALERT"
    assert results[1]["status"] == "LOGIN ALERT"
    json.dumps(results)

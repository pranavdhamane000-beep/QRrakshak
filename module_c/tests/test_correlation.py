import json

from module_c.correlation import check_correlation


email_event = {
    "event_id": "EMAIL001",
    "user_id": "asha@example.com",
    "timestamp": "2026-12-28T09:00:00Z",
    "risk": "HIGH",
    "indicators": ["Urgent credential reset"],
}


# Test 1: Same user, login within 72 hours
def test_valid_correlation():
    login_event = {
        "event_id": "LOGIN006",
        "user_id": "asha@example.com",
        "timestamp": "2026-12-29T10:00:00Z",
        "status": "LOGIN ALERT",
        "signals": ["New device", "Unusual login hour"],
        "evidence": {"device_id": "DEVICE999"},
    }

    result = check_correlation(email_event, login_event)

    assert result["status"] == "Possible cross-channel correlation"
    assert result["confidence_score"] == 65.28
    assert result["email_event_id"] == "EMAIL001"
    assert result["login_event_id"] == "LOGIN006"
    assert result["user_id"] == "asha@example.com"
    assert result["evidence"]["email"]["indicators"] == ["Urgent credential reset"]
    assert result["evidence"]["login"]["signals"] == ["New device", "Unusual login hour"]
    assert result["confidence_breakdown"]["score_type"] == "provisional_temporal_proximity_score"
    assert result["confidence_breakdown"]["conditions"]["same_user_match"] is True
    assert result["confidence_breakdown"]["conditions"]["within_window"] is True
    assert "probability of account compromise" in result["confidence_breakdown"]["note"]
    json.dumps(result)


# Test 2: Login after 73 hours
def test_outside_72_hours():
    login_event = {
        "event_id": "LOGIN007",
        "user_id": "asha@example.com",
        "timestamp": "2026-12-31T10:00:00Z",
        "status": "LOGIN ALERT",
    }

    result = check_correlation(email_event, login_event)

    assert result["status"] == "No correlation: Outside 72-hour window"
    assert result["confidence_score"] is None
    assert result["confidence_breakdown"]["conditions"]["within_window"] is False


# Test 3: Different users
def test_different_users():
    login_event = {
        "event_id": "LOGIN008",
        "user_id": "rahul@example.com",
        "timestamp": "2026-12-29T10:00:00Z",
        "status": "LOGIN ALERT",
    }

    result = check_correlation(email_event, login_event)

    assert result["status"] == "No correlation: Different users"
    assert result["confidence_breakdown"]["conditions"]["same_user_match"] is False


# Test 4: Login before email
def test_login_before_email():
    login_event = {
        "event_id": "LOGIN009",
        "user_id": "asha@example.com",
        "timestamp": "2026-12-27T10:00:00Z",
        "status": "LOGIN ALERT",
    }

    result = check_correlation(email_event, login_event)

    assert result["status"] == "No correlation: Login did not happen after email"
    assert result["confidence_breakdown"]["conditions"]["login_after_email"] is False


# Test 5: Exactly 72 hours
def test_exactly_72_hours():
    login_event = {
        "event_id": "LOGIN010",
        "user_id": "asha@example.com",
        "timestamp": "2026-12-31T09:00:00Z",
        "status": "LOGIN ALERT",
    }

    result = check_correlation(email_event, login_event)

    assert result["status"] == "Possible cross-channel correlation"
    assert result["confidence_score"] == 0.0


# Test 6: 71-hour boundary
def test_71_hours_boundary():
    login_event = {
        "event_id": "LOGIN011",
        "user_id": "asha@example.com",
        "timestamp": "2026-12-31T08:00:00Z",
        "status": "LOGIN ALERT",
    }

    result = check_correlation(email_event, login_event)

    assert result["status"] == "Possible cross-channel correlation"
    assert result["time_difference_hours"] == 71.0
    assert result["confidence_score"] == 1.39


# Test 7: Medium-risk email and non-alert login
def test_medium_risk_email_and_non_alert_login():
    medium_email = {
        "event_id": "EMAIL002",
        "user_id": "asha@example.com",
        "timestamp": "2026-12-28T09:00:00Z",
        "risk": "MEDIUM",
    }
    login_alert = {
        "event_id": "LOGIN012",
        "user_id": "asha@example.com",
        "timestamp": "2026-12-28T10:00:00Z",
        "status": "LOGIN ALERT",
    }
    res_med = check_correlation(medium_email, login_alert)
    assert res_med["status"] == "No correlation: Email is not high risk"
    assert res_med["confidence_score"] is None

    normal_login = {
        "event_id": "LOGIN013",
        "user_id": "asha@example.com",
        "timestamp": "2026-12-28T10:00:00Z",
        "status": "NO LOGIN ALERT",
    }
    res_no_alert = check_correlation(email_event, normal_login)
    assert res_no_alert["status"] == "No correlation: Login alert not detected"
    assert res_no_alert["confidence_score"] is None


# Test 8: UTC offset equivalence and user_id normalization
def test_utc_offset_equivalence_and_normalized_user():
    # Email: 2026-12-28T14:30:00+05:30 == 2026-12-28T09:00:00Z
    ist_email = {
        "event_id": "EMAIL003",
        "user_id": " Asha@Example.com ",
        "timestamp": "2026-12-28T14:30:00+05:30",
        "risk": "HIGH",
    }
    utc_login = {
        "event_id": "LOGIN014",
        "user_id": "asha@example.com",
        "timestamp": "2026-12-28T10:00:00Z",
        "status": "LOGIN ALERT",
    }
    result = check_correlation(ist_email, utc_login)
    assert result["status"] == "Possible cross-channel correlation"
    assert result["time_difference_hours"] == 1.0
    assert result["confidence_score"] == 98.61


# Test 9: Missing/invalid timestamps, missing fields, and NaN values
def test_missing_invalid_timestamps_and_nan_fields():
    bad_ts_login = {
        "event_id": "LOGIN015",
        "user_id": "asha@example.com",
        "timestamp": None,
        "status": "LOGIN ALERT",
        "evidence": {"mfa_attempts": float("nan")},
    }
    res = check_correlation(email_event, bad_ts_login)
    assert res["status"] == "No correlation: Missing or invalid timestamp"
    assert res["confidence_score"] is None
    assert res["evidence"]["login"]["evidence"]["mfa_attempts"] is None
    json.dumps(res)

    missing_user_login = {
        "event_id": "LOGIN016",
        "user_id": float("nan"),
        "timestamp": "2026-12-28T10:00:00Z",
        "status": "LOGIN ALERT",
    }
    res2 = check_correlation(email_event, missing_user_login)
    assert res2["status"] == "No correlation: Missing user_id"
    json.dumps(res2)

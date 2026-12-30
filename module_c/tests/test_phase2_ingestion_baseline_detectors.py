from datetime import timezone
import pandas as pd

from module_c.baseline import PROVISIONAL_MIN_BASELINE_LOGINS, build_user_baselines
from module_c.login_reader import load_login_logs
from module_c.mfa_detection import PROVISIONAL_MFA_THRESHOLD, detect_mfa_fatigue
from module_c.new_device_detection import detect_new_device
from module_c.unusual_hour_detection import detect_unusual_hour


def test_load_login_logs_valid_csv():
    df = load_login_logs("sample_data/module_c/normal_logins.csv")
    assert len(df) == 5
    assert isinstance(df["timestamp"].dtype, pd.DatetimeTZDtype)
    assert str(df["timestamp"].dt.tz) == "UTC"
    assert df["timestamp"].isna().sum() == 0
    assert df["timestamp_ambiguous"].tolist() == [False] * 5


def test_load_login_logs_structured_input_and_utc_normalization():
    records = [
        {
            "login_id": "SYN001",
            "user_id": "test1@example.com",
            "timestamp": "2026-12-30T14:30:00+05:30",  # 09:00 UTC
            "latitude": 18.5204,
            "longitude": 73.8567,
            "device_id": "DEV1",
            "mfa_attempts": 1,
        },
        {
            "login_id": "SYN002",
            "user_id": "test1@example.com",
            "timestamp": "2026-12-30T10:00:00Z",
            "latitude": "18.5204",
            "longitude": "73.8567",
            "device_id": "DEV1",
            "mfa_attempts": "2",
        },
    ]
    df = load_login_logs(records)
    assert len(df) == 2
    assert df.loc[0, "timestamp"].tzinfo == timezone.utc
    assert df.loc[0, "timestamp"].hour == 9
    assert df.loc[1, "timestamp"].hour == 10
    assert df.loc[1, "mfa_attempts"] == 2


def test_load_login_logs_invalid_and_missing_fields():
    records = [
        {
            "login_id": "SYN003",
            "user_id": "test2@example.com",
            "timestamp": None,
            "latitude": "bad_lat",
            "longitude": 73.8567,
            "device_id": None,
            "mfa_attempts": "invalid",
        },
        {
            "login_id": "SYN004",
            "user_id": "test2@example.com",
            "timestamp": "2026-12-30T09:00:00",  # naive -> ambiguous
            "latitude": 18.5204,
            "longitude": 73.8567,
            "device_id": "DEV2",
            "mfa_attempts": float("nan"),
        },
    ]
    df = load_login_logs(records)
    assert len(df) == 2
    assert pd.isna(df.loc[0, "timestamp"])
    assert pd.isna(df.loc[1, "timestamp"])
    assert bool(df.loc[1, "timestamp_ambiguous"]) is True
    assert pd.isna(df.loc[0, "latitude"])
    assert pd.isna(df.loc[0, "mfa_attempts"])
    assert pd.isna(df.loc[1, "mfa_attempts"])


def test_build_user_baselines_and_insufficient_history():
    baselines = build_user_baselines("sample_data/module_c/normal_logins.csv")
    assert PROVISIONAL_MIN_BASELINE_LOGINS == 3

    asha = baselines["asha@example.com"]
    assert asha["total_logins"] == 3
    assert asha["usual_login_hours"] == [9, 10, 13]
    assert asha["known_devices"] == ["DEVICE001"]
    assert asha["known_locations"] == [(18.5204, 73.8567)]
    assert asha["has_sufficient_baseline"] is True
    assert asha["baseline_status"] == "sufficient"
    assert asha["timezone_ambiguity"] is False

    # rahul@example.com only has 2 logins in normal_logins.csv (< 3)
    rahul = baselines["rahul@example.com"]
    assert rahul["total_logins"] == 2
    assert rahul["has_sufficient_baseline"] is False
    assert rahul["baseline_status"] == "insufficient_baseline"


def test_new_device_detection_known_new_unknown_and_missing():
    baselines = build_user_baselines("sample_data/module_c/normal_logins.csv")

    assert detect_new_device("asha@example.com", "DEVICE001", baselines) == "No new device signal"
    assert detect_new_device("asha@example.com", "DEVICE999", baselines) == "New device signal"
    assert detect_new_device("unknown@example.com", "DEVICE001", baselines) == "Insufficient baseline"
    assert detect_new_device("rahul@example.com", "DEVICE002", baselines) == "Insufficient baseline"
    assert detect_new_device("asha@example.com", None, baselines) == "Invalid device_id"
    assert detect_new_device("asha@example.com", float("nan"), baselines) == "Invalid device_id"
    assert detect_new_device(None, "DEVICE001", baselines) == "Insufficient baseline"


def test_unusual_hour_detection_normal_unusual_invalid_and_ambiguous():
    baselines = build_user_baselines("sample_data/module_c/normal_logins.csv")

    assert detect_unusual_hour("asha@example.com", 10, baselines) == "No unusual hour signal"
    assert detect_unusual_hour("asha@example.com", 3, baselines) == "Unusual login hour signal"
    assert detect_unusual_hour("unknown@example.com", 10, baselines) == "Insufficient baseline"
    assert detect_unusual_hour("rahul@example.com", 9, baselines) == "Insufficient baseline"

    # Invalid hours
    for bad_hour in (-1, 24, None, float("nan"), True, 10.5, "abc"):
        assert detect_unusual_hour("asha@example.com", bad_hour, baselines) == "Invalid login hour"

    # Timezone ambiguity safeguard
    assert (
        detect_unusual_hour("asha@example.com", 3, baselines, timezone_ambiguous=True)
        == "Timezone ambiguity: review required"
    )


def test_mfa_detection_thresholds_and_invalid_values():
    assert PROVISIONAL_MFA_THRESHOLD == 3
    assert detect_mfa_fatigue(1) == "No repeated MFA signal"
    assert detect_mfa_fatigue(2) == "No repeated MFA signal"
    assert detect_mfa_fatigue(3) == "Repeated MFA attempts signal"
    assert detect_mfa_fatigue(5) == "Repeated MFA attempts signal"

    # Configurable threshold
    assert detect_mfa_fatigue(3, threshold=4) == "No repeated MFA signal"
    assert detect_mfa_fatigue(4, threshold=4) == "Repeated MFA attempts signal"

    # None, NaN, and invalid values
    for bad_val in (None, float("nan"), -1, True, 2.5, "abc", ""):
        assert detect_mfa_fatigue(bad_val) == "Invalid MFA attempts"

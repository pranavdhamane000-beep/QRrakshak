from datetime import datetime, timezone
import importlib
import math

from module_c.impossible_travel import (
    calculate_distance,
    calculate_time_difference,
    detect_impossible_travel,
)
from module_c.utils import parse_utc_timestamp, validate_coordinates


def test_parse_utc_timestamp_valid_z_and_offset():
    dt_z = parse_utc_timestamp("2026-12-30T09:00:00Z")
    assert dt_z == datetime(2026, 12, 30, 9, 0, 0, tzinfo=timezone.utc)

    dt_ist = parse_utc_timestamp("2026-12-30T14:30:00+05:30")
    assert dt_ist == datetime(2026, 12, 30, 9, 0, 0, tzinfo=timezone.utc)
    assert dt_ist.tzinfo == timezone.utc


def test_parse_utc_timestamp_naive_and_invalid():
    assert parse_utc_timestamp("2026-12-30T09:00:00") is None
    assert parse_utc_timestamp("2026-12-30T09:00:00", assume_utc=True) == datetime(
        2026, 12, 30, 9, 0, 0, tzinfo=timezone.utc
    )
    assert parse_utc_timestamp(None) is None
    assert parse_utc_timestamp("") is None
    assert parse_utc_timestamp(float("nan")) is None
    assert parse_utc_timestamp("not-a-timestamp") is None
    assert parse_utc_timestamp(12345) is None


def test_validate_coordinates_valid_and_invalid():
    assert validate_coordinates(18.5204, 73.8567) == (18.5204, 73.8567)
    assert validate_coordinates(-90, 180) == (-90.0, 180.0)
    assert validate_coordinates(91.0, 0.0) is None
    assert validate_coordinates(0.0, -181.0) is None
    assert validate_coordinates(None, 73.8567) is None
    assert validate_coordinates(float("nan"), 73.8567) is None
    assert validate_coordinates(float("inf"), 73.8567) is None
    assert validate_coordinates("bad", 73.8567) is None
    assert validate_coordinates(True, 73.8567) is None


def test_haversine_antipodal_no_domain_error():
    dist = calculate_distance(0.0, 0.0, 0.0, 180.0)
    assert dist is not None
    assert math.isclose(dist, math.pi * 6371.0, rel_tol=1e-6)


def test_impossible_travel_normal_and_anomalous():
    # Pune to Mumbai (~120 km) in 3 hours -> ~40 km/h
    normal = detect_impossible_travel(
        18.5204, 73.8567, "2026-12-30T06:00:00Z",
        19.0760, 72.8777, "2026-12-30T09:00:00Z",
    )
    assert normal == "No impossible travel signal"

    # Pune to Delhi (~1170 km) in 1 hour -> >900 km/h
    anomalous = detect_impossible_travel(
        18.5204, 73.8567, "2026-12-30T09:00:00Z",
        28.6139, 77.2090, "2026-12-30T10:00:00Z",
    )
    assert anomalous == "Impossible travel signal"


def test_impossible_travel_configurable_threshold():
    # Pune to Mumbai (~120 km) in 1 hour -> ~120 km/h
    assert detect_impossible_travel(
        18.5204, 73.8567, "2026-12-30T09:00:00Z",
        19.0760, 72.8777, "2026-12-30T10:00:00Z",
        speed_threshold=100.0,
    ) == "Impossible travel signal"


def test_impossible_travel_chronological_ordering_and_utc_offsets():
    # Reversed order: time2 < time1
    assert calculate_time_difference("2026-12-30T10:00:00Z", "2026-12-30T09:00:00Z") == -1.0
    assert detect_impossible_travel(
        18.5204, 73.8567, "2026-12-30T10:00:00Z",
        28.6139, 77.2090, "2026-12-30T09:00:00Z",
    ) == "Invalid login time sequence"

    # Same instant expressed in different timezones (+05:30 vs Z)
    assert detect_impossible_travel(
        18.5204, 73.8567, "2026-12-30T09:00:00Z",
        28.6139, 77.2090, "2026-12-30T14:30:00+05:30",
    ) == "Invalid login time sequence"

    # 1 hour later expressed in +05:30
    assert detect_impossible_travel(
        18.5204, 73.8567, "2026-12-30T09:00:00Z",
        28.6139, 77.2090, "2026-12-30T15:30:00+05:30",
    ) == "Impossible travel signal"


def test_impossible_travel_missing_and_invalid_inputs():
    assert detect_impossible_travel(
        None, 73.8567, "2026-12-30T09:00:00Z",
        28.6139, 77.2090, "2026-12-30T10:00:00Z",
    ) == "Invalid coordinates"

    assert detect_impossible_travel(
        18.5204, 73.8567, None,
        28.6139, 77.2090, "2026-12-30T10:00:00Z",
    ) == "Invalid timestamp"

    assert detect_impossible_travel(
        18.5204, 73.8567, "2026-12-30T09:00:00",
        28.6139, 77.2090, "2026-12-30T10:00:00Z",
    ) == "Invalid timestamp"


def test_imports_have_no_stdout_side_effects(capsys):
    for mod_name in (
        "module_c.login_reader",
        "module_c.baseline",
        "module_c.new_device_detection",
        "module_c.unusual_hour_detection",
        "module_c.mfa_detection",
        "module_c.login_analyzer",
        "module_c.login_engine",
        "module_c.impossible_travel",
        "module_c.correlation",
    ):
        mod = importlib.import_module(mod_name)
        importlib.reload(mod)

    captured = capsys.readouterr()
    assert captured.out == ""

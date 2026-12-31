"""Unified login anomaly analysis engine for Module C."""

from typing import Any, Dict, Iterable, List, Mapping, Optional, Union

import pandas as pd

try:
    from module_c.baseline import PROVISIONAL_MIN_BASELINE_LOGINS, build_user_baselines
    from module_c.impossible_travel import (
        calculate_distance,
        calculate_speed,
        calculate_time_difference,
        detect_impossible_travel,
    )
    from module_c.login_analyzer import PROVISIONAL_MIN_ALERT_SIGNALS, analyze_login
    from module_c.login_reader import load_login_logs
    from module_c.mfa_detection import PROVISIONAL_MFA_THRESHOLD, detect_mfa_fatigue
    from module_c.new_device_detection import detect_new_device
    from module_c.unusual_hour_detection import detect_unusual_hour
    from module_c.utils import is_missing, parse_utc_timestamp, validate_coordinates
except ImportError:
    from baseline import PROVISIONAL_MIN_BASELINE_LOGINS, build_user_baselines
    from impossible_travel import (
        calculate_distance,
        calculate_speed,
        calculate_time_difference,
        detect_impossible_travel,
    )
    from login_analyzer import PROVISIONAL_MIN_ALERT_SIGNALS, analyze_login
    from login_reader import load_login_logs
    from mfa_detection import PROVISIONAL_MFA_THRESHOLD, detect_mfa_fatigue
    from new_device_detection import detect_new_device
    from unusual_hour_detection import detect_unusual_hour
    from utils import is_missing, parse_utc_timestamp, validate_coordinates


def _clean_str(value: Any) -> Optional[str]:
    if is_missing(value):
        return None
    text = str(value).strip()
    return text if text else None


def _positive_vpn_hint(value: Any) -> bool:
    """Only explicit affirmative values from CSV or JSON indicate VPN use."""
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "yes", "on", "y", "t"}
    return isinstance(value, (bool, int, float)) and value == 1


def _clean_int(value: Any) -> Optional[int]:
    if is_missing(value) or isinstance(value, bool):
        return None
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    if pd.isna(num) or not num.is_integer():
        return None
    return int(num)


def _format_utc_iso(dt: Any) -> Optional[str]:
    if dt is None or pd.isna(dt):
        return None
    return dt.isoformat().replace("+00:00", "Z")


def analyze_login_event(
    login_event: Mapping[str, Any],
    login_history: Union[pd.DataFrame, str, Iterable[Mapping[str, Any]]],
    min_logins: int = PROVISIONAL_MIN_BASELINE_LOGINS,
    mfa_threshold: int = PROVISIONAL_MFA_THRESHOLD,
    speed_threshold: float = 900.0,
    min_signals: int = PROVISIONAL_MIN_ALERT_SIGNALS,
    baselines: Optional[Mapping[str, Mapping[str, Any]]] = None,
    assume_utc: bool = False,
) -> Dict[str, Any]:
    """Analyze a single login event against historical logs and return structured evidence."""
    history_df = (
        login_history
        if isinstance(login_history, pd.DataFrame)
        else load_login_logs(login_history, assume_utc=assume_utc)
    )
    user_baselines = (
        baselines
        if baselines is not None
        else build_user_baselines(history_df, min_logins=min_logins, assume_utc=assume_utc)
    )

    event_id = _clean_str(login_event.get("login_id")) or _clean_str(login_event.get("event_id"))
    user_id = _clean_str(login_event.get("user_id"))
    raw_timestamp = login_event.get("timestamp")
    parsed_ts = parse_utc_timestamp(raw_timestamp, assume_utc=assume_utc)
    timestamp_iso = _format_utc_iso(parsed_ts)
    login_hour = parsed_ts.hour if parsed_ts is not None else None

    device_id = _clean_str(login_event.get("device_id"))
    ip_address = _clean_str(login_event.get("ip_address"))
    mfa_attempts = _clean_int(login_event.get("mfa_attempts"))
    coords = validate_coordinates(login_event.get("latitude"), login_event.get("longitude"))

    review_flags: List[str] = []
    notes: List[str] = []

    if parsed_ts is None:
        review_flags.append("timezone_ambiguity_review")
        notes.append("Login timestamp is missing, invalid, or lacks timezone context.")

    user_baseline = user_baselines.get(user_id) if user_id is not None else None
    has_sufficient_baseline = bool(
        user_baseline is not None and user_baseline.get("has_sufficient_baseline", False)
    )
    baseline_status = "sufficient" if has_sufficient_baseline else "insufficient_baseline"

    if not has_sufficient_baseline:
        review_flags.append("insufficient_baseline")

    # 1. New device detection
    new_device_status = detect_new_device(user_id, device_id, user_baselines)
    new_device_flag = new_device_status == "New device signal"

    # 2. Unusual hour detection
    event_tz_ambiguous = parsed_ts is None or bool(login_event.get("timezone_ambiguous", False))
    unusual_hour_status = detect_unusual_hour(
        user_id,
        login_hour,
        user_baselines,
        timezone_ambiguous=event_tz_ambiguous,
    )
    if unusual_hour_status == "Timezone ambiguity: review required" and "timezone_ambiguity_review" not in review_flags:
        review_flags.append("timezone_ambiguity_review")
    unusual_hour_flag = unusual_hour_status == "Unusual login hour signal"

    # 3. Repeated MFA attempts detection
    mfa_status = detect_mfa_fatigue(login_event.get("mfa_attempts"), threshold=mfa_threshold)
    mfa_flag = mfa_status == "Repeated MFA attempts signal"

    # 4. Impossible travel detection (against latest valid prior login for the user)
    impossible_travel_status = "Insufficient history for travel check"
    impossible_travel_flag = False
    prev_login_id: Optional[str] = None
    prev_timestamp_iso: Optional[str] = None
    distance_km: Optional[float] = None
    time_diff_hours: Optional[float] = None
    speed_kmh: Optional[float] = None

    if user_id is not None and not history_df.empty and "user_id" in history_df.columns:
        user_history = history_df[history_df["user_id"] == user_id].dropna(subset=["timestamp"])
        if not user_history.empty:
            if parsed_ts is not None:
                prior_history = user_history[user_history["timestamp"] < parsed_ts].sort_values("timestamp")
            else:
                prior_history = user_history.sort_values("timestamp")

            if not prior_history.empty:
                prev_row = prior_history.iloc[-1]
                prev_login_id = _clean_str(prev_row.get("login_id"))
                prev_ts = prev_row.get("timestamp")
                prev_timestamp_iso = _format_utc_iso(prev_ts)

                impossible_travel_status = detect_impossible_travel(
                    prev_row.get("latitude"),
                    prev_row.get("longitude"),
                    prev_timestamp_iso,
                    coords[0] if coords else None,
                    coords[1] if coords else None,
                    timestamp_iso,
                    speed_threshold=speed_threshold,
                )
                impossible_travel_flag = impossible_travel_status == "Impossible travel signal"

                if coords is not None:
                    distance_km = calculate_distance(
                        prev_row.get("latitude"),
                        prev_row.get("longitude"),
                        coords[0],
                        coords[1],
                    )
                if prev_timestamp_iso and timestamp_iso:
                    time_diff_hours = calculate_time_difference(prev_timestamp_iso, timestamp_iso)
                if distance_km is not None and time_diff_hours is not None and time_diff_hours > 0:
                    speed_kmh = round(calculate_speed(distance_km, time_diff_hours), 2)
                    distance_km = round(distance_km, 2)
                    time_diff_hours = round(time_diff_hours, 2)
                elif distance_km is not None:
                    distance_km = round(distance_km, 2)

    # VPN-related location change review safeguard (advisory only, not definitive VPN detection)
    vpn_hint = any(
        _positive_vpn_hint(login_event.get(field))
        for field in ("is_vpn", "vpn_suspected", "proxy_or_vpn")
    )
    known_location_changed = bool(
        has_sufficient_baseline
        and coords is not None
        and user_baseline is not None
        and coords not in user_baseline.get("known_locations", [])
    )
    if vpn_hint or (impossible_travel_flag and new_device_status == "No new device signal") or (
        known_location_changed and new_device_status == "No new device signal"
    ):
        review_flags.append("vpn_location_change_review")
        notes.append(
            "Location change observed with a known device or VPN indicator; manual review recommended (not definitive VPN detection)."
        )

    analysis = analyze_login(
        new_device=new_device_flag,
        unusual_hour=unusual_hour_flag,
        mfa_fatigue=mfa_flag,
        impossible_travel=impossible_travel_flag,
        min_signals=min_signals,
        review_flags=review_flags,
    )

    return {
        "event_id": event_id,
        "login_id": event_id,
        "user_id": user_id,
        "timestamp": timestamp_iso,
        "signals": analysis["signals"],
        "signal_count": analysis["signal_count"],
        "signal_reasons": {
            "new_device": new_device_status,
            "unusual_hour": unusual_hour_status,
            "mfa_fatigue": mfa_status,
            "impossible_travel": impossible_travel_status,
        },
        "baseline_status": baseline_status,
        "review_flags": analysis["review_flags"],
        "status": analysis["result"],
        "evidence": {
            "device_id": device_id,
            "ip_address": ip_address,
            "latitude": coords[0] if coords else None,
            "longitude": coords[1] if coords else None,
            "mfa_attempts": mfa_attempts,
            "previous_login_id": prev_login_id,
            "previous_timestamp": prev_timestamp_iso,
            "distance_km": distance_km,
            "time_difference_hours": time_diff_hours,
            "speed_kmh": speed_kmh,
            "notes": notes,
        },
    }


def analyze_login_events(
    login_events: Union[pd.DataFrame, Iterable[Mapping[str, Any]]],
    login_history: Union[pd.DataFrame, str, Iterable[Mapping[str, Any]]],
    min_logins: int = PROVISIONAL_MIN_BASELINE_LOGINS,
    mfa_threshold: int = PROVISIONAL_MFA_THRESHOLD,
    speed_threshold: float = 900.0,
    min_signals: int = PROVISIONAL_MIN_ALERT_SIGNALS,
    assume_utc: bool = False,
) -> List[Dict[str, Any]]:
    """Analyze a batch of login events and return a list of structured results."""
    history_df = (
        login_history
        if isinstance(login_history, pd.DataFrame)
        else load_login_logs(login_history, assume_utc=assume_utc)
    )
    baselines = build_user_baselines(history_df, min_logins=min_logins, assume_utc=assume_utc)

    if isinstance(login_events, pd.DataFrame):
        records = login_events.to_dict(orient="records")
    else:
        records = [dict(ev) for ev in login_events]

    return [
        analyze_login_event(
            event,
            history_df,
            min_logins=min_logins,
            mfa_threshold=mfa_threshold,
            speed_threshold=speed_threshold,
            min_signals=min_signals,
            baselines=baselines,
            assume_utc=assume_utc,
        )
        for event in records
    ]


def main() -> None:
    file_path = "sample_data/module_c/normal_logins.csv"
    new_login = {
        "login_id": "LOGIN006",
        "user_id": "asha@example.com",
        "timestamp": "2026-12-30T03:00:00Z",
        "latitude": 28.6139,
        "longitude": 77.2090,
        "device_id": "DEVICE999",
        "ip_address": "203.0.113.50",
        "mfa_attempts": 3,
    }
    result = analyze_login_event(new_login, file_path)
    print("LOGIN ENGINE RESULT")
    print(result)


if __name__ == "__main__":
    main()

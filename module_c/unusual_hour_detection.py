"""Unusual login-hour anomaly detector for Module C."""

import math
from typing import Any, Mapping, Optional

try:
    from module_c.utils import is_missing
except ImportError:
    from utils import is_missing


def _parse_login_hour(login_hour: Any) -> Optional[int]:
    if is_missing(login_hour) or isinstance(login_hour, bool):
        return None
    try:
        hour_float = float(login_hour)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(hour_float) or not hour_float.is_integer():
        return None
    hour_int = int(hour_float)
    if 0 <= hour_int <= 23:
        return hour_int
    return None


def detect_unusual_hour(
    user_id: Any,
    login_hour: Any,
    baseline: Optional[Mapping[str, Any]] = None,
    timezone_ambiguous: bool = False,
) -> str:
    """Detect whether a UTC login hour falls outside the user's baseline hours."""
    parsed_hour = _parse_login_hour(login_hour)
    if parsed_hour is None:
        return "Invalid login hour"

    if is_missing(user_id):
        return "Insufficient baseline"

    user_key = str(user_id).strip()
    if baseline is None or user_key not in baseline:
        return "Insufficient baseline"

    user_entry = baseline[user_key]
    if isinstance(user_entry, Mapping):
        if user_entry.get("has_sufficient_baseline") is False:
            return "Insufficient baseline"
        if timezone_ambiguous or user_entry.get("timezone_ambiguity", False):
            return "Timezone ambiguity: review required"
        user_hours = user_entry.get("usual_login_hours", [])
    else:
        if timezone_ambiguous:
            return "Timezone ambiguity: review required"
        user_hours = user_entry

    if not user_hours:
        return "Insufficient baseline"

    if parsed_hour in user_hours:
        return "No unusual hour signal"

    return "Unusual login hour signal"


if __name__ == "__main__":
    try:
        from module_c.baseline import build_user_baselines
    except ImportError:
        from baseline import build_user_baselines

    sample_baseline = build_user_baselines("sample_data/module_c/normal_logins.csv")
    print("UNUSUAL LOGIN HOUR DETECTION")
    print("Asha - 10 UTC:", detect_unusual_hour("asha@example.com", 10, sample_baseline))
    print("Asha - 03 UTC:", detect_unusual_hour("asha@example.com", 3, sample_baseline))
    print("Unknown user:", detect_unusual_hour("unknown@example.com", 4, sample_baseline))

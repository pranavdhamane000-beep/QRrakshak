"""Per-user behavioral baseline construction for Module C."""

from typing import Any, Dict, Iterable, Mapping, Union

import pandas as pd

try:
    from module_c.login_reader import load_login_logs
    from module_c.utils import is_missing, validate_coordinates
except ImportError:
    from login_reader import load_login_logs
    from utils import is_missing, validate_coordinates

# Provisional default minimum logins required for a sufficient baseline.
# This is a configurable prototype value, not an officially validated threshold.
PROVISIONAL_MIN_BASELINE_LOGINS = 3


def build_user_baselines(
    login_data: Union[pd.DataFrame, str, Iterable[Mapping[str, Any]]],
    min_logins: int = PROVISIONAL_MIN_BASELINE_LOGINS,
    assume_utc: bool = False,
) -> Dict[str, Dict[str, Any]]:
    """Build per-user login baselines from a DataFrame, CSV path, or structured records.

    Calculates total_logins, usual_login_hours (UTC), known_devices, and known_locations,
    and explicitly flags insufficient baseline history and timezone ambiguity.
    """
    if min_logins < 1:
        raise ValueError("min_logins must be at least 1")

    df = (
        login_data.copy()
        if isinstance(login_data, pd.DataFrame)
        else load_login_logs(login_data, assume_utc=assume_utc)
    )

    if df.empty or "user_id" not in df.columns:
        return {}

    baselines: Dict[str, Dict[str, Any]] = {}

    for user_id, group in df.groupby("user_id", dropna=True):
        if is_missing(user_id):
            continue
        user_key = str(user_id).strip()
        if not user_key:
            continue

        total_logins = int(len(group))

        valid_timestamps = group["timestamp"].dropna() if "timestamp" in group.columns else pd.Series([], dtype="datetime64[ns, UTC]")
        usual_hours = sorted({int(ts.hour) for ts in valid_timestamps})

        known_devices = []
        if "device_id" in group.columns:
            seen_devices = set()
            for dev in group["device_id"]:
                if not is_missing(dev):
                    dev_str = str(dev).strip()
                    if dev_str and dev_str not in seen_devices:
                        seen_devices.add(dev_str)
                        known_devices.append(dev_str)

        known_locations = []
        if "latitude" in group.columns and "longitude" in group.columns:
            seen_locs = set()
            for lat, lon in zip(group["latitude"], group["longitude"]):
                coords = validate_coordinates(lat, lon)
                if coords is not None and coords not in seen_locs:
                    seen_locs.add(coords)
                    known_locations.append(coords)

        timezone_ambiguity = False
        if "timestamp_ambiguous" in group.columns and bool(group["timestamp_ambiguous"].any()):
            timezone_ambiguity = True
        if "timezone" in group.columns:
            tz_values = {str(tz).strip() for tz in group["timezone"] if not is_missing(tz)}
            if len(tz_values) > 1:
                timezone_ambiguity = True

        has_sufficient = total_logins >= min_logins
        baselines[user_key] = {
            "total_logins": total_logins,
            "usual_login_hours": usual_hours,
            "known_devices": known_devices,
            "known_locations": known_locations,
            "has_sufficient_baseline": has_sufficient,
            "baseline_status": "sufficient" if has_sufficient else "insufficient_baseline",
            "min_logins_required": min_logins,
            "timezone_ambiguity": timezone_ambiguity,
        }

    return baselines


def main() -> None:
    file_path = "sample_data/module_c/normal_logins.csv"
    baselines = build_user_baselines(file_path)

    print("USER BEHAVIOUR BASELINE")
    for user_id, info in baselines.items():
        print(user_id, "->", info)


if __name__ == "__main__":
    main()

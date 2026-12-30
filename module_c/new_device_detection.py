"""New-device anomaly detector for Module C."""

from typing import Any, Mapping, Optional

try:
    from module_c.utils import is_missing
except ImportError:
    from utils import is_missing


def detect_new_device(
    user_id: Any,
    device_id: Any,
    baseline: Optional[Mapping[str, Any]] = None,
) -> str:
    """Detect whether a login uses a device not seen in the user's baseline."""
    if is_missing(user_id):
        return "Insufficient baseline"

    if is_missing(device_id):
        return "Invalid device_id"

    user_key = str(user_id).strip()
    device_key = str(device_id).strip()

    if baseline is None or user_key not in baseline:
        return "Insufficient baseline"

    user_entry = baseline[user_key]
    if isinstance(user_entry, Mapping):
        if user_entry.get("has_sufficient_baseline") is False:
            return "Insufficient baseline"
        user_devices = user_entry.get("known_devices", [])
    else:
        user_devices = user_entry

    if not user_devices:
        return "Insufficient baseline"

    if device_key in user_devices:
        return "No new device signal"

    return "New device signal"


if __name__ == "__main__":
    try:
        from module_c.baseline import build_user_baselines
    except ImportError:
        from baseline import build_user_baselines

    sample_baseline = build_user_baselines("sample_data/module_c/normal_logins.csv")
    print("NEW DEVICE DETECTION")
    print("Asha - DEVICE001:", detect_new_device("asha@example.com", "DEVICE001", sample_baseline))
    print("Asha - DEVICE999:", detect_new_device("asha@example.com", "DEVICE999", sample_baseline))
    print("Unknown user:", detect_new_device("unknown@example.com", "DEVICE003", sample_baseline))

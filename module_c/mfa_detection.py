"""Repeated MFA attempt (MFA fatigue) detector for Module C."""

import math
from typing import Any

try:
    from module_c.utils import is_missing
except ImportError:
    from utils import is_missing

# Configurable prototype threshold preserved from initial implementation.
PROVISIONAL_MFA_THRESHOLD = 3


def detect_mfa_fatigue(
    mfa_attempts: Any,
    threshold: int = PROVISIONAL_MFA_THRESHOLD,
) -> str:
    """Detect repeated MFA attempts at or above the configured threshold."""
    if threshold < 1:
        raise ValueError("threshold must be at least 1")

    if is_missing(mfa_attempts) or isinstance(mfa_attempts, bool):
        return "Invalid MFA attempts"

    try:
        attempts_float = float(mfa_attempts)
    except (TypeError, ValueError):
        return "Invalid MFA attempts"

    if not math.isfinite(attempts_float) or attempts_float < 0 or not attempts_float.is_integer():
        return "Invalid MFA attempts"

    if int(attempts_float) >= threshold:
        return "Repeated MFA attempts signal"

    return "No repeated MFA signal"


if __name__ == "__main__":
    print("MFA DETECTION")
    print("1 attempt:", detect_mfa_fatigue(1))
    print("3 attempts:", detect_mfa_fatigue(3))
    print("5 attempts:", detect_mfa_fatigue(5))

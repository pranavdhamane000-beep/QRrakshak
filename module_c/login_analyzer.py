"""Login signal aggregation and alert rule evaluator for Module C."""

from typing import Any, Dict, Iterable, Optional

PROVISIONAL_MIN_ALERT_SIGNALS = 2


def analyze_login(
    new_device: bool = False,
    unusual_hour: bool = False,
    mfa_fatigue: bool = False,
    impossible_travel: bool = False,
    min_signals: int = PROVISIONAL_MIN_ALERT_SIGNALS,
    review_flags: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """Aggregate login anomaly signals and apply the minimum-signal alert rule."""
    if min_signals < 1:
        raise ValueError("min_signals must be at least 1")

    signals = []

    if new_device:
        signals.append("New device")

    if unusual_hour:
        signals.append("Unusual login hour")

    if mfa_fatigue:
        signals.append("Repeated MFA attempts")

    if impossible_travel:
        signals.append("Impossible travel")

    signal_count = len(signals)
    result = "LOGIN ALERT" if signal_count >= min_signals else "NO LOGIN ALERT"

    return {
        "signal_count": signal_count,
        "signals": signals,
        "result": result,
        "review_flags": list(review_flags) if review_flags else [],
    }


if __name__ == "__main__":
    print("LOGIN ANOMALY ANALYZER")
    print("\nTest 1:", analyze_login(True, False, False))
    print("\nTest 2:", analyze_login(True, True, False))
    print("\nTest 3:", analyze_login(True, True, True, True))
    print("\nTest 4:", analyze_login(False, False, False, False))

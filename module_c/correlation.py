"""Cross-channel email-to-login correlation for Module C."""

import math
from typing import Any, Dict, Mapping, Optional

try:
    from module_c.utils import is_missing, parse_utc_timestamp
except ImportError:
    from utils import is_missing, parse_utc_timestamp

PROVISIONAL_CORRELATION_WINDOW_HOURS = 72.0


def _sanitize_json(value: Any) -> Any:
    """Recursively convert values into JSON-serializable forms without discarding data."""
    if value is None:
        return None
    if isinstance(value, float):
        return None if not math.isfinite(value) else value
    if isinstance(value, (str, int, bool)):
        return value
    if isinstance(value, Mapping):
        return {str(k): _sanitize_json(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_sanitize_json(item) for item in value]
    return str(value)


def _clean_str(value: Any) -> Optional[str]:
    if is_missing(value):
        return None
    text = str(value).strip()
    return text if text else None


def convert_timestamp(timestamp: Any, assume_utc: bool = False):
    """Convert an ISO timestamp or datetime into a UTC-aware datetime."""
    return parse_utc_timestamp(timestamp, assume_utc=assume_utc)


def calculate_confidence(
    time_difference: Optional[float],
    window_hours: float = PROVISIONAL_CORRELATION_WINDOW_HOURS,
) -> Optional[float]:
    """Calculate provisional temporal proximity score: 100 * (1 - dt / window_hours).

    This is a temporal proximity score, not a probability of account compromise.
    """
    if window_hours <= 0:
        raise ValueError("window_hours must be positive")
    if time_difference is None or not math.isfinite(time_difference):
        return None
    if time_difference < 0 or time_difference > window_hours:
        return None

    confidence = 100.0 * (1.0 - time_difference / window_hours)
    return round(confidence, 2)


def _build_breakdown(
    same_user_match: Optional[bool],
    email_risk_high: Optional[bool],
    login_alert_detected: Optional[bool],
    login_after_email: Optional[bool],
    within_window: Optional[bool],
    time_difference_hours: Optional[float],
    window_hours: float,
    score: Optional[float],
) -> Dict[str, Any]:
    decay_factor = None
    if (
        within_window
        and time_difference_hours is not None
        and 0 <= time_difference_hours <= window_hours
    ):
        decay_factor = round(1.0 - (time_difference_hours / window_hours), 6)

    return {
        "score_type": "provisional_temporal_proximity_score",
        "formula": f"100 * (1 - time_difference_hours / {window_hours})",
        "note": "Provisional temporal proximity score only; does not represent a probability of account compromise.",
        "conditions": {
            "same_user_match": same_user_match,
            "email_risk_high": email_risk_high,
            "login_alert_detected": login_alert_detected,
            "login_after_email": login_after_email,
            "within_window": within_window,
        },
        "time_difference_hours": round(time_difference_hours, 2)
        if time_difference_hours is not None
        else None,
        "window_hours": window_hours,
        "time_decay_factor": decay_factor,
        "temporal_proximity_score": score,
    }


def _extract_evidence(
    email_event: Mapping[str, Any],
    login_event: Mapping[str, Any],
    email_event_id: Optional[str],
    login_event_id: Optional[str],
    email_user: Optional[str],
    login_user: Optional[str],
    email_ts_iso: Optional[str],
    login_ts_iso: Optional[str],
    email_risk: Optional[str],
    login_status: Optional[str],
) -> Dict[str, Any]:
    return {
        "email": {
            "event_id": email_event_id,
            "user_id": email_user,
            "timestamp": email_ts_iso,
            "risk": email_risk,
            "indicators": _sanitize_json(
                email_event.get("indicators") or email_event.get("reasons")
            ),
            "evidence": _sanitize_json(email_event.get("evidence")),
        },
        "login": {
            "event_id": login_event_id,
            "user_id": login_user,
            "timestamp": login_ts_iso,
            "status": login_status,
            "signals": _sanitize_json(login_event.get("signals")),
            "signal_reasons": _sanitize_json(login_event.get("signal_reasons")),
            "review_flags": _sanitize_json(login_event.get("review_flags")),
            "evidence": _sanitize_json(login_event.get("evidence")),
        },
    }


def check_correlation(
    email_event: Mapping[str, Any],
    login_event: Mapping[str, Any],
    window_hours: float = PROVISIONAL_CORRELATION_WINDOW_HOURS,
    assume_utc: bool = False,
) -> Dict[str, Any]:
    """Check cross-channel correlation between a high-risk email and a login alert."""
    if not isinstance(email_event, Mapping) or not isinstance(login_event, Mapping):
        return {
            "status": "No correlation: Invalid event data",
            "confidence_score": None,
            "confidence_breakdown": _build_breakdown(
                None, None, None, None, None, None, window_hours, None
            ),
            "evidence": None,
        }

    email_event_id = _clean_str(email_event.get("event_id") or email_event.get("email_id"))
    login_event_id = _clean_str(login_event.get("event_id") or login_event.get("login_id"))

    email_user_raw = _clean_str(email_event.get("user_id"))
    login_user_raw = _clean_str(login_event.get("user_id"))
    email_user_norm = email_user_raw.lower() if email_user_raw else None
    login_user_norm = login_user_raw.lower() if login_user_raw else None

    email_risk_raw = _clean_str(email_event.get("risk") or email_event.get("risk_level"))
    email_risk = email_risk_raw.upper() if email_risk_raw else None

    login_status_raw = _clean_str(login_event.get("status") or login_event.get("result"))
    login_status = login_status_raw.upper() if login_status_raw else None

    email_time = convert_timestamp(email_event.get("timestamp"), assume_utc=assume_utc)
    login_time = convert_timestamp(login_event.get("timestamp"), assume_utc=assume_utc)
    email_ts_iso = email_time.isoformat().replace("+00:00", "Z") if email_time else None
    login_ts_iso = login_time.isoformat().replace("+00:00", "Z") if login_time else None

    email_risk_high = email_risk == "HIGH"
    login_alert_detected = login_status == "LOGIN ALERT"
    same_user_match = (
        email_user_norm is not None
        and login_user_norm is not None
        and email_user_norm == login_user_norm
    )

    evidence = _extract_evidence(
        email_event,
        login_event,
        email_event_id,
        login_event_id,
        email_user_raw,
        login_user_raw,
        email_ts_iso,
        login_ts_iso,
        email_risk,
        login_status,
    )

    if not email_risk_high:
        return {
            "status": "No correlation: Email is not high risk",
            "email_event_id": email_event_id,
            "login_event_id": login_event_id,
            "user_id": email_user_raw or login_user_raw,
            "confidence_score": None,
            "confidence_breakdown": _build_breakdown(
                same_user_match, False, login_alert_detected, None, None, None, window_hours, None
            ),
            "evidence": evidence,
        }

    if not login_alert_detected:
        return {
            "status": "No correlation: Login alert not detected",
            "email_event_id": email_event_id,
            "login_event_id": login_event_id,
            "user_id": email_user_raw or login_user_raw,
            "confidence_score": None,
            "confidence_breakdown": _build_breakdown(
                same_user_match, True, False, None, None, None, window_hours, None
            ),
            "evidence": evidence,
        }

    if email_user_norm is None or login_user_norm is None:
        return {
            "status": "No correlation: Missing user_id",
            "email_event_id": email_event_id,
            "login_event_id": login_event_id,
            "user_id": email_user_raw or login_user_raw,
            "confidence_score": None,
            "confidence_breakdown": _build_breakdown(
                False, True, True, None, None, None, window_hours, None
            ),
            "evidence": evidence,
        }

    if not same_user_match:
        return {
            "status": "No correlation: Different users",
            "email_event_id": email_event_id,
            "login_event_id": login_event_id,
            "user_id": email_user_raw,
            "confidence_score": None,
            "confidence_breakdown": _build_breakdown(
                False, True, True, None, None, None, window_hours, None
            ),
            "evidence": evidence,
        }

    if email_time is None or login_time is None:
        return {
            "status": "No correlation: Missing or invalid timestamp",
            "email_event_id": email_event_id,
            "login_event_id": login_event_id,
            "user_id": email_user_raw,
            "confidence_score": None,
            "confidence_breakdown": _build_breakdown(
                True, True, True, None, None, None, window_hours, None
            ),
            "evidence": evidence,
        }

    if login_time <= email_time:
        return {
            "status": "No correlation: Login did not happen after email",
            "email_event_id": email_event_id,
            "login_event_id": login_event_id,
            "user_id": email_user_raw,
            "confidence_score": None,
            "confidence_breakdown": _build_breakdown(
                True, True, True, False, False, None, window_hours, None
            ),
            "evidence": evidence,
        }

    time_difference = (login_time - email_time).total_seconds() / 3600.0

    if time_difference > window_hours:
        return {
            "status": f"No correlation: Outside {int(window_hours)}-hour window",
            "email_event_id": email_event_id,
            "login_event_id": login_event_id,
            "user_id": email_user_raw,
            "time_difference_hours": round(time_difference, 2),
            "confidence_score": None,
            "confidence_breakdown": _build_breakdown(
                True, True, True, True, False, time_difference, window_hours, None
            ),
            "evidence": evidence,
        }

    confidence = calculate_confidence(time_difference, window_hours=window_hours)

    return {
        "status": "Possible cross-channel correlation",
        "email_event_id": email_event_id,
        "login_event_id": login_event_id,
        "user_id": email_user_raw,
        "time_difference_hours": round(time_difference, 2),
        "confidence_score": confidence,
        "confidence_breakdown": _build_breakdown(
            True, True, True, True, True, time_difference, window_hours, confidence
        ),
        "evidence": evidence,
    }


if __name__ == "__main__":
    sample_email = {
        "event_id": "EMAIL001",
        "user_id": "asha@example.com",
        "timestamp": "2026-12-28T09:00:00Z",
        "risk": "HIGH",
    }
    sample_login = {
        "event_id": "LOGIN006",
        "user_id": "asha@example.com",
        "timestamp": "2026-12-29T10:00:00Z",
        "status": "LOGIN ALERT",
    }
    print(check_correlation(sample_email, sample_login))

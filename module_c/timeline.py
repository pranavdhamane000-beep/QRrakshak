"""Evidence-rich chronological incident timeline builder for Module C."""

import math
from typing import Any, Dict, Iterable, List, Mapping, Optional

try:
    from module_c.utils import is_missing, parse_utc_timestamp
except ImportError:
    from utils import is_missing, parse_utc_timestamp


def _sanitize_json(value: Any) -> Any:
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


def _normalize_event(
    event: Mapping[str, Any],
    default_type: Optional[str],
    assume_utc: bool,
) -> Dict[str, Any]:
    event_id = _clean_str(
        event.get("event_id")
        or event.get("login_id")
        or event.get("email_id")
        or event.get("qr_id")
        or event.get("url_id")
    )
    user_id = _clean_str(event.get("user_id"))
    event_type = _clean_str(event.get("event_type") or event.get("channel") or default_type) or "unknown"
    risk_level = _clean_str(event.get("risk_level") or event.get("risk") or event.get("status"))

    parsed_ts = parse_utc_timestamp(event.get("timestamp"), assume_utc=assume_utc)
    ts_iso = parsed_ts.isoformat().replace("+00:00", "Z") if parsed_ts else None

    evidence_payload: Dict[str, Any] = {}
    for key in (
        "evidence",
        "signals",
        "signal_reasons",
        "review_flags",
        "indicators",
        "reasons",
        "device_id",
        "ip_address",
        "url_metadata",
        "qr_metadata",
    ):
        if key in event and not is_missing(event.get(key)):
            evidence_payload[key] = _sanitize_json(event.get(key))

    return {
        "event_id": event_id,
        "user_id": user_id,
        "event_type": event_type,
        "timestamp": ts_iso,
        "timestamp_status": "valid_utc" if parsed_ts is not None else "missing_or_invalid",
        "risk_level": risk_level,
        "evidence": evidence_payload,
        "_sort_dt": parsed_ts,
    }


def build_incident_timeline(
    events: Optional[Iterable[Mapping[str, Any]]] = None,
    email_events: Optional[Iterable[Mapping[str, Any]]] = None,
    qr_events: Optional[Iterable[Mapping[str, Any]]] = None,
    url_events: Optional[Iterable[Mapping[str, Any]]] = None,
    login_events: Optional[Iterable[Mapping[str, Any]]] = None,
    assume_utc: bool = False,
) -> Dict[str, Any]:
    """Build a chronological, evidence-rich timeline across email, QR, URL, and login events."""
    normalized: List[Dict[str, Any]] = []

    sources = [
        (events, None),
        (email_events, "email"),
        (qr_events, "qr"),
        (url_events, "url"),
        (login_events, "login"),
    ]

    for source_iter, default_type in sources:
        if source_iter is None:
            continue
        for item in source_iter:
            if isinstance(item, Mapping):
                normalized.append(_normalize_event(item, default_type, assume_utc=assume_utc))

    # Sort valid UTC timestamps chronologically; place missing/invalid timestamps at the end
    # without discarding them.
    indexed = list(enumerate(normalized))
    indexed.sort(
        key=lambda pair: (
            pair[1]["_sort_dt"] is None,
            pair[1]["_sort_dt"] if pair[1]["_sort_dt"] is not None else 0,
            pair[0],
        )
    )

    timeline_entries: List[Dict[str, Any]] = []
    valid_count = 0
    missing_count = 0

    for _, entry in indexed:
        if entry["_sort_dt"] is not None:
            valid_count += 1
        else:
            missing_count += 1
        entry_copy = {k: v for k, v in entry.items() if k != "_sort_dt"}
        timeline_entries.append(entry_copy)

    return {
        "total_events": len(timeline_entries),
        "valid_timestamp_count": valid_count,
        "missing_timestamp_count": missing_count,
        "advisory_note": "Chronological event timeline for investigation; correlation does not prove account compromise.",
        "timeline": timeline_entries,
    }

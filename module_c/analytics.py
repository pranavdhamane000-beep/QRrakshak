"""Historical incident analytics for Module C."""

from collections import Counter
from typing import Any, Dict, Iterable, Mapping

try:
    from module_c.utils import is_missing, parse_utc_timestamp
except ImportError:
    from utils import is_missing, parse_utc_timestamp


def compute_incident_analytics(
    incidents: Iterable[Mapping[str, Any]],
    assume_utc: bool = False,
) -> Dict[str, Any]:
    """Compute incident counts by date (UTC), severity, and signal type."""
    by_date: Counter = Counter()
    by_severity: Counter = Counter()
    by_signal_type: Counter = Counter()
    total_incidents = 0

    for incident in incidents:
        if not isinstance(incident, Mapping):
            continue

        total_incidents += 1

        parsed_ts = parse_utc_timestamp(incident.get("timestamp"), assume_utc=assume_utc)
        date_key = parsed_ts.date().isoformat() if parsed_ts is not None else "unknown_date"
        by_date[date_key] += 1

        raw_severity = (
            incident.get("severity")
            or incident.get("risk_level")
            or incident.get("risk")
            or incident.get("status")
        )
        severity_key = str(raw_severity).strip() if not is_missing(raw_severity) else "unknown"
        if not severity_key:
            severity_key = "unknown"
        by_severity[severity_key] += 1

        signals = incident.get("signals")
        if isinstance(signals, (list, tuple, set)):
            valid_signals = [str(s).strip() for s in signals if not is_missing(s) and str(s).strip()]
            if valid_signals:
                for sig in valid_signals:
                    by_signal_type[sig] += 1
            else:
                by_signal_type["unspecified"] += 1
        else:
            by_signal_type["unspecified"] += 1

    sorted_dates = {
        k: by_date[k]
        for k in sorted(by_date.keys(), key=lambda d: (d == "unknown_date", d))
    }

    return {
        "total_incidents": total_incidents,
        "incidents_by_date": sorted_dates,
        "incidents_by_severity": dict(sorted(by_severity.items())),
        "incidents_by_signal_type": dict(sorted(by_signal_type.items())),
    }

import json

from module_c.analytics import compute_incident_analytics
from module_c.timeline import build_incident_timeline


def test_build_incident_timeline_chronological_and_missing_timestamps():
    email_events = [
        {
            "event_id": "EMAIL001",
            "user_id": "asha@example.com",
            "timestamp": "2026-12-28T14:30:00+05:30",  # 09:00 UTC
            "risk": "HIGH",
            "indicators": ["Lookalike domain"],
        }
    ]
    qr_events = [
        {
            "event_id": "QR001",
            "user_id": "asha@example.com",
            "timestamp": "2026-12-28T09:15:00Z",
            "risk_level": "MEDIUM",
            "qr_metadata": {"source": "synthetic_pdf"},
        }
    ]
    url_events = [
        {
            "event_id": "URL001",
            "user_id": "asha@example.com",
            "timestamp": None,  # missing timestamp must be preserved, not discarded
            "risk_level": "HIGH",
            "url_metadata": {"category": "synthetic_phish"},
        }
    ]
    login_events = [
        {
            "event_id": "LOGIN006",
            "user_id": "asha@example.com",
            "timestamp": "2026-12-28T10:00:00Z",
            "status": "LOGIN ALERT",
            "signals": ["New device", "Impossible travel"],
        }
    ]

    result = build_incident_timeline(
        email_events=email_events,
        qr_events=qr_events,
        url_events=url_events,
        login_events=login_events,
    )

    assert result["total_events"] == 4
    assert result["valid_timestamp_count"] == 3
    assert result["missing_timestamp_count"] == 1
    assert "does not prove account compromise" in result["advisory_note"]

    ids_in_order = [item["event_id"] for item in result["timeline"]]
    assert ids_in_order == ["EMAIL001", "QR001", "LOGIN006", "URL001"]
    assert result["timeline"][0]["timestamp"] == "2026-12-28T09:00:00Z"
    assert result["timeline"][-1]["timestamp_status"] == "missing_or_invalid"
    assert result["timeline"][2]["evidence"]["signals"] == ["New device", "Impossible travel"]
    json.dumps(result)


def test_compute_incident_analytics_by_date_severity_and_signal():
    incidents = [
        {
            "event_id": "INC001",
            "timestamp": "2026-12-28T09:00:00Z",
            "severity": "HIGH",
            "signals": ["New device", "Unusual login hour"],
        },
        {
            "event_id": "INC002",
            "timestamp": "2026-12-28T18:45:00+05:30",  # 2026-12-28T13:15:00Z
            "severity": "MEDIUM",
            "signals": ["New device"],
        },
        {
            "event_id": "INC003",
            "timestamp": None,
            # No severity and no signals -> must not invent values
        },
    ]

    analytics = compute_incident_analytics(incidents)

    assert analytics["total_incidents"] == 3
    assert analytics["incidents_by_date"] == {
        "2026-12-28": 2,
        "unknown_date": 1,
    }
    assert analytics["incidents_by_severity"] == {
        "HIGH": 1,
        "MEDIUM": 1,
        "unknown": 1,
    }
    assert analytics["incidents_by_signal_type"] == {
        "New device": 2,
        "Unusual login hour": 1,
        "unspecified": 1,
    }
    json.dumps(analytics)

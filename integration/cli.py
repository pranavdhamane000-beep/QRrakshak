"""Command-line entry point for the integrated QRakshak backend.

Usage:
    python -m integration.cli demo --db data/demo.db
    python -m integration.cli analyze-email module_a/samples/02_qr_in_pdf.eml
    python -m integration.cli analyze-logins --history sample_data/module_c/normal_logins.csv --events sample_data/module_c/test_logins_anomalies.csv
    python -m integration.cli serve --db data/qrakashak.db   # UI at http://127.0.0.1:8000/
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from email.message import EmailMessage
from pathlib import Path
from typing import Any

from .pipeline import analyze_email
from .service import QRakshakService

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLES_DIR = PROJECT_ROOT / "module_a" / "samples"
MODULE_C_DATA = PROJECT_ROOT / "sample_data" / "module_c"


def _dump(data: Any) -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass
    print(json.dumps(data, indent=2, ensure_ascii=False))


def _synthetic_correlation_email() -> bytes:
    """Build a synthetic HIGH-risk email matching Module C's demo user/timestamp."""
    message = EmailMessage()
    message["From"] = "SBI Support <help@sbi-kyc-update.example>"
    message["To"] = "Asha <asha@example.com>"
    message["Subject"] = "[DEMO] KYC verification required"
    message["Date"] = "Mon, 28 Dec 2026 09:00:00 +0000"
    message["Message-ID"] = "<qrakashak-demo-correlation@demo.example>"
    message.set_content(
        "Your KYC is pending. Verify now: http://sbi-kyc-update.xyz/login?verify=pan"
    )
    return message.as_bytes()


def cmd_analyze_email(args: argparse.Namespace) -> int:
    result = analyze_email(Path(args.file).read_bytes())
    _dump(result)
    return 0


def cmd_analyze_logins(args: argparse.Namespace) -> int:
    service = QRakshakService(db_path=args.db)
    try:
        results = service.process_login_events(args.events, args.history)
        _dump(results)
    finally:
        service.close()
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    service = QRakshakService(db_path=args.db)
    try:
        email_batch = service.ingest_email_folder(SAMPLES_DIR)
        demo_email = service.ingest_email(_synthetic_correlation_email())
        login_results = service.process_login_events(
            MODULE_C_DATA / "test_logins_anomalies.csv",
            MODULE_C_DATA / "normal_logins.csv",
        )
        correlations = service.correlate_stored()
        possible = [
            c for c in correlations if c.get("status") == "Possible cross-channel correlation"
        ]
        timeline = service.build_timeline()
        analytics = service.analytics()
        summary = {
            "db": str(Path(args.db).resolve()),
            "sample_email_batch": email_batch["summary"],
            "demo_correlation_email": {
                "email_id": demo_email["email_id"],
                "risk_level": demo_email["risk_level"],
                "duplicate": demo_email["duplicate"],
                "indicators": demo_email["indicators"][:3],
            },
            "login_events": {
                "total": len(login_results),
                "alerts": sum(1 for r in login_results if r["status"] == "LOGIN ALERT"),
            },
            "correlations": {
                "tested_pairs": len(correlations),
                "possible": len(possible),
                "possible_pairs": [
                    {
                        "email_event_id": c["email_event_id"],
                        "login_event_id": c["login_event_id"],
                        "time_difference_hours": c.get("time_difference_hours"),
                        "confidence_score": c.get("confidence_score"),
                    }
                    for c in possible
                ],
            },
            "timeline": {
                "total_events": timeline["total_events"],
                "valid_timestamp_count": timeline["valid_timestamp_count"],
                "missing_timestamp_count": timeline["missing_timestamp_count"],
            },
            "login_analytics": analytics,
        }
        _dump(summary)
    finally:
        service.close()
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    if args.db:
        os.environ["QRAKSHAK_DB"] = args.db
    uvicorn.run("app:app", host=args.host, port=args.port, reload=args.reload)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m integration.cli")
    sub = parser.add_subparsers(dest="command", required=True)

    p_email = sub.add_parser("analyze-email", help="Run Module A + Module B on one .eml file")
    p_email.add_argument("file")
    p_email.set_defaults(func=cmd_analyze_email)

    p_logins = sub.add_parser("analyze-logins", help="Run Module C login analysis")
    p_logins.add_argument("--history", required=True, help="Baseline login history CSV")
    p_logins.add_argument("--events", required=True, help="Login events CSV")
    p_logins.add_argument("--db", default="data/qrakashak.db", help="SQLite database path")
    p_logins.set_defaults(func=cmd_analyze_logins)

    p_demo = sub.add_parser("demo", help="Ingest sample emails, run Module C demo data and summarize")
    p_demo.add_argument("--db", default="data/demo.db", help="SQLite database path")
    p_demo.set_defaults(func=cmd_demo)

    p_serve = sub.add_parser(
        "serve", help="Start the FastAPI backend + URL checker UI (http://127.0.0.1:8000/)"
    )
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8000)
    p_serve.add_argument("--db", default=None, help="SQLite database path (default data/qrakashak.db)")
    p_serve.add_argument("--reload", action="store_true")
    p_serve.set_defaults(func=cmd_serve)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

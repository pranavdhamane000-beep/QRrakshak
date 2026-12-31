"""Run from the project root with python benchmark_pipeline.py. Times in ms."""

import argparse
import csv
import json
import math
import statistics
import tempfile
from pathlib import Path
from time import perf_counter

ROOT = Path(__file__).resolve().parent


def timed(fn, *args, **kwargs):
    start = perf_counter()
    value = fn(*args, **kwargs)
    return value, 1000 * (perf_counter() - start)


def summary(samples):
    values = sorted(samples)
    return dict(n=len(values), median=round(statistics.median(values), 3),
                p95=round(values[math.ceil(0.95 * len(values)) - 1], 3),
                maximum=round(values[-1], 3))


def check_api():
    """Compare the run response with stored matches and CSV-style vs typed inputs."""
    from fastapi.testclient import TestClient
    from app import create_app
    from integration.cli import MODULE_C_DATA, _synthetic_correlation_email

    def records(filename):
        with (MODULE_C_DATA / filename).open(encoding="utf8", newline="") as f:
            return list(csv.DictReader(f))

    history = records("normal_logins.csv")
    events = records("test_logins_anomalies.csv")
    by_id = {row["login_id"]: row for row in events}
    normal, alert = by_id["SCEN_NORM_01"], by_id["SCEN_IT_01"]

    def analyze(client, rows):
        response = client.post("/api/logins/analyze", json={"history": history, "events": rows})
        return response.raise_for_status().json()["results"]

    def counts(client):
        run = client.post("/api/correlations/run", json={}).raise_for_status().json()
        saved = client.get("/api/correlations?only_possible=true").raise_for_status().json()
        return run["possible_count"], len(saved["correlations"])

    email = _synthetic_correlation_email()
    with TestClient(create_app(":memory:")) as client:
        client.post("/api/emails", content=email).raise_for_status()
        analyze(client, [{k: v for k, v in alert.items() if k != "login_id"}])
        missing = counts(client)
    with TestClient(create_app(":memory:")) as client:
        client.post("/api/emails", content=email).raise_for_status()
        analyze(client, [alert])
        before = counts(client)
        analyze(client, [{**normal, "login_id": alert["login_id"]}])
        after = counts(client)
        strings = analyze(client, events)
        typed = analyze(client, [{**e, "is_vpn": e["is_vpn"] == "True"} for e in events])
        flags = tuple(sum("vpn_location_change_review" in r["review_flags"] for r in rows)
                      for rows in (strings, typed))
    print("Missing ID (computed, stored)", missing)
    print("Replacing alert (computed, stored)", before, "->", after)
    print("VPN reviews (CSV strings, booleans)", flags)
    if missing != (1, 1) or before != (1, 1) or after != (0, 0) or flags != (1, 1):
        raise SystemExit("API consistency checks failed")


def check_startup():
    """Measure application startup separately from the first request in a fresh process."""
    from fastapi.testclient import TestClient
    from app import create_app

    fixtures = json.loads((ROOT / "sample_data/module_b/url_fixtures.json").read_text("utf8"))
    payload = {"url": fixtures[0]["url"]}
    start = perf_counter()
    with TestClient(create_app(":memory:")) as client:
        startup_ms = 1000 * (perf_counter() - start)
        response, first_ms = timed(client.post, "/api/url/analyze", json=payload)
        assert response.raise_for_status().json()["error"] is None
        assert client.get("/health").raise_for_status().json()["ml_ready"] is True
        print("FastAPI startup after imports (ms)", round(startup_ms, 2))
        print("First URL request after startup (ms)", round(first_ms, 2))


def main():
    start = perf_counter()
    from integration.cli import MODULE_C_DATA, SAMPLES_DIR, _synthetic_correlation_email
    from integration.pipeline import correlate_events
    from integration.service import QRakshakService
    print("Integration imports", round(1000 * (perf_counter() - start), 2))
    fixtures = json.loads((ROOT / "sample_data/module_b/url_fixtures.json").read_text("utf8"))
    urls = [f["url"] for f in fixtures if "expected_error" not in f]
    service = QRakshakService(":memory:")
    try:
        first, ms = timed(service.analyze_url, urls[0])
        assert first["error"] is None, first["error"]
        print("First URL after imports", round(ms, 2))
        times = []
        for url in urls * 5:
            result, ms = timed(service.analyze_url, url)
            assert result["error"] is None, result["error"]
            times.append(ms)
        print("Warm URL", summary(times))
    finally:
        service.close()

    from fastapi.testclient import TestClient
    from app import create_app
    with TestClient(create_app(":memory:")) as client:
        client.post("/api/url/analyze", json={"url": urls[0]}).raise_for_status()
        times = []
        for url in urls * 3:
            response, ms = timed(client.post, "/api/url/analyze", json={"url": url})
            response.raise_for_status()
            assert response.json()["error"] is None
            times.append(ms)
        print("Warm URL via in-process API", summary(times))

    samples = sorted(SAMPLES_DIR.glob("*.eml"))
    per_file = {p.name: [] for p in samples}
    events = MODULE_C_DATA / "test_logins_anomalies.csv"
    history = MODULE_C_DATA / "normal_logins.csv"
    for run in range(3):
        fd_file = tempfile.NamedTemporaryFile(dir=ROOT, suffix=".db", delete=False)
        db_path = Path(fd_file.name)
        fd_file.close()
        try:
            service = QRakshakService(str(db_path))
            try:
                batch = 0
                for path in samples:
                    result, ms = timed(service.ingest_email_file, path)
                    per_file[path.name].append(ms)
                    batch += ms
                assert len(service.list_emails()) == 18
                _, extra = timed(service.ingest_email, _synthetic_correlation_email())
                logins, login_ms = timed(service.process_login_events, events, history)
                pairs, corr_ms = timed(service.correlate_stored)
                timeline, timeline_ms = timed(service.build_timeline)
                analytics, analytics_ms = timed(service.analytics)
                assert len(logins) == 14 and len(pairs) == 6
                assert len(service.list_correlations(only_possible=True)) == 5
                assert timeline["total_events"] == 65 and analytics["total_incidents"] == 14
                repeat, repeat_ms = timed(service.ingest_email_folder, SAMPLES_DIR)
                assert repeat["summary"]["duplicate"] == len(samples)
                print("Run", run + 1, {name: round(ms, 2) for name, ms in
                      dict(emails=batch, extra_email=extra, logins=login_ms,
                           correlation=corr_ms, timeline=timeline_ms, analytics=analytics_ms,
                           duplicate_batch=repeat_ms).items()})
            finally:
                service.close()
        finally:
            db_path.unlink(missing_ok=True)
    for name, values in sorted(per_file.items(), key=lambda x: -sum(x[1])):
        print(name, [round(t, 2) for t in values])

    # One matching alert per user, keeping the output linear as both inputs grow.
    for size in (100, 500, 1000):
        emails = [dict(user_id=str(i), event_id=f"E{i}", risk="HIGH",
                       timestamp="2026-12-28T09:00:00Z") for i in range(size)]
        alerts = [dict(user_id=str(i), event_id=f"L{i}", status="LOGIN ALERT",
                       timestamp="2026-12-29T09:00:00Z") for i in range(size)]
        times = []
        for _ in range(3):
            pairs, ms = timed(correlate_events, emails, alerts)
            assert len(pairs) == size
            times.append(round(ms, 2))
        print("Correlation per side", size, times)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check-api", action="store_true", help="Run API consistency checks")
    mode.add_argument("--startup", action="store_true", help="Measure API startup and first request")
    args = parser.parse_args()
    if args.check_api:
        check_api()
    elif args.startup:
        check_startup()
    else:
        main()

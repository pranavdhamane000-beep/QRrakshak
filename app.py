"""QRakshak backend API and offline safety dashboard.

Run:
    uvicorn app:app --reload
    python -m integration.cli serve

Then open http://127.0.0.1:8000/ for the dashboard (JSON API docs at /docs).
Email bodies are accepted as raw RFC 822 / .eml bytes, e.g.:
    curl --data-binary "@module_a/samples/02_qr_in_pdf.eml" http://127.0.0.1:8000/api/emails/analyze
"""

from __future__ import annotations

import csv
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

from integration import DEFAULT_DB_PATH, QRakshakService
from integration.service import LOGIN_OPTION_KEYS
from integration.scan_tools import example_scans, read_logins, scan_image
from module_b.url_analyzer import URLAnalyzer

STATIC_DIR = Path(__file__).resolve().parent / "static"


class URLAnalyzeRequest(BaseModel):
    url: str
    email_id: str | None = None
    user_id: str | None = None


class LoginFiles(BaseModel):
    events: str
    history: str


def create_app(db_path: str | None = None, url_analyzer: Any = None) -> FastAPI:
    """Build the FastAPI app. ``db_path`` defaults to env QRAKSHAK_DB or data/qrakashak.db."""
    instance: QRakshakService | None = None
    ml_ready: bool | None = None

    def service() -> QRakshakService:
        nonlocal instance
        if instance is None:
            path = db_path or os.environ.get("QRAKSHAK_DB", DEFAULT_DB_PATH)
            analyzer = url_analyzer if url_analyzer is not None else URLAnalyzer()
            instance = QRakshakService(db_path=path, url_analyzer=analyzer)
        return instance

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        nonlocal instance, ml_ready
        backend = service()
        try:
            # Wait for the worker's shared analyzer before accepting requests.
            # Custom analyzers implementing only analyze() remain supported.
            preload = getattr(backend.url_analyzer, "preload", None)
            if callable(preload):
                ml_ready = await run_in_threadpool(preload)
                if not ml_ready:
                    logging.getLogger(__name__).error(
                        "URL model unavailable. Check Module B artifacts and restart the worker."
                    )
            yield
        finally:
            backend.close()
            instance = None
            ml_ready = None

    app = FastAPI(
        lifespan=lifespan,
        title="QRakshak API",
        version="1.0.0",
        description=(
            "Offline quishing-to-incident backend integrating Module A (email/QR/UPI), "
            "Module B (URL phishing intelligence) and Module C (login anomalies, "
            "correlation, timeline, analytics)."
        ),
    )
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/health")
    def health(response: Response) -> dict[str, Any]:
        if ml_ready is False:
            response.status_code = 503
        return {
            "status": "degraded" if ml_ready is False else "ok",
            "ml_ready": ml_ready,
            "modules": ["module_a", "module_b", "module_c", "integration"],
            "offline": True,
        }

    @app.post("/api/url/analyze")
    def analyze_url(payload: URLAnalyzeRequest) -> dict[str, Any]:
        """Static/string-only Module B URL check used by the local UI."""
        return service().analyze_url(
            payload.url, email_id=payload.email_id, user_id=payload.user_id
        )

    @app.get("/api/scans/examples")
    def examples() -> list[dict]:
        return example_scans(service())

    @app.post("/api/qr/analyze")
    async def analyze_qr(request: Request) -> list[dict]:
        raw = await request.body()
        try:
            return await run_in_threadpool(scan_image, raw, service())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/emails/analyze")
    async def analyze_email(request: Request) -> dict[str, Any]:
        raw = await request.body()
        try:
            return await run_in_threadpool(service().analyze_email, raw)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/emails")
    async def ingest_email(request: Request) -> dict[str, Any]:
        raw = await request.body()
        try:
            return await run_in_threadpool(service().ingest_email, raw)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/emails")
    def list_emails(limit: int = Query(default=100, ge=1, le=1000)) -> dict[str, Any]:
        return {"emails": service().list_emails(limit=limit)}

    @app.get("/api/emails/{email_id}")
    def get_email(email_id: str) -> dict[str, Any]:
        payload = service().get_email(email_id)
        if payload is None:
            raise HTTPException(status_code=404, detail="Email not found")
        return payload

    @app.post("/api/logins/analyze")
    def analyze_logins(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        events = payload.get("events")
        if not isinstance(events, list):
            raise HTTPException(
                status_code=422, detail="'events' must be a list of login event objects"
            )
        history = payload.get("history")
        history_path = payload.get("history_path")
        if history is None and history_path is None:
            raise HTTPException(
                status_code=422,
                detail="Provide 'history' (list of login records) or 'history_path' (CSV)",
            )
        if history is not None and not isinstance(history, list):
            raise HTTPException(status_code=422, detail="'history' must be a list")
        if history_path is not None and not isinstance(history_path, str):
            raise HTTPException(status_code=422, detail="'history_path' must be a string")

        options = {key: payload[key] for key in LOGIN_OPTION_KEYS if key in payload}
        history_source: Any = history_path if history is None else history
        try:
            results = service().process_login_events(events, history_source, **options)
        except (ValueError, TypeError, OSError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return {
            "results": results,
            "alerts": [r for r in results if r.get("status") == "LOGIN ALERT"],
        }

    @app.post("/api/logins/import")
    def import_logins(files: LoginFiles) -> dict[str, Any]:
        try:
            history = read_logins(files.history)
            events = read_logins(files.events)
        except (csv.Error, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return analyze_logins({"events": events, "history": history})

    @app.get("/api/logins")
    def list_logins() -> dict[str, Any]:
        return {"logins": service().list_login_events()}

    @app.post("/api/correlations/run")
    def run_correlations(payload: dict[str, Any] | None = Body(default=None)) -> dict[str, Any]:
        raw_window = (payload or {}).get("window_hours", 72.0)
        try:
            window_hours = float(raw_window)
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=422, detail="'window_hours' must be a number") from exc
        if window_hours <= 0:
            raise HTTPException(status_code=422, detail="'window_hours' must be positive")
        results = service().correlate_stored(window_hours=window_hours)
        return {
            "results": results,
            "possible_count": sum(
                1 for r in results if r.get("status") == "Possible cross-channel correlation"
            ),
        }

    @app.get("/api/correlations")
    def list_correlations(only_possible: bool = False) -> dict[str, Any]:
        return {"correlations": service().list_correlations(only_possible=only_possible)}

    @app.get("/api/timeline")
    def get_timeline(user_id: str | None = None) -> dict[str, Any]:
        return service().build_timeline(user_id=user_id)

    @app.get("/api/analytics")
    def get_analytics() -> dict[str, Any]:
        analytics = service().analytics()
        analytics["emails_by_risk"] = service().email_risk_summary()
        return analytics

    return app


app = create_app()

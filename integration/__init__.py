"""QRakshak backend integration layer (Modules A + B + C, SQLite, API-ready service)."""

from .database import QRakshakDatabase
from .pipeline import analyze_email, assemble_timeline, correlate_events
from .service import DEFAULT_DB_PATH, QRakshakService

__all__ = [
    "DEFAULT_DB_PATH",
    "QRakshakDatabase",
    "QRakshakService",
    "analyze_email",
    "assemble_timeline",
    "correlate_events",
]

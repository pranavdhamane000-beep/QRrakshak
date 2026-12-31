"""SQLite persistence for the integrated QRakshak backend."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from .login_ids import with_login_ids


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class QRakshakDatabase:
    """Small thread-safe SQLite store for emails, URLs, logins and correlations.

    Emails use ``email_id`` as primary key with ``INSERT OR IGNORE`` so repeated
    ingestion of the same email is skipped, matching Module A's contract.
    """

    def __init__(self, path: str | Path = "data/qrakashak.db") -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._init_schema()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS emails (
                email_id TEXT PRIMARY KEY,
                message_id TEXT,
                user_id TEXT,
                sender TEXT,
                subject TEXT,
                timestamp TEXT,
                risk_level TEXT,
                risk_score REAL,
                review_required INTEGER NOT NULL DEFAULT 0,
                needs_review INTEGER NOT NULL DEFAULT 0,
                analyzed_at TEXT,
                payload_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS email_fingerprints (
                raw_sha256 BLOB PRIMARY KEY,
                email_id TEXT NOT NULL REFERENCES emails(email_id) ON DELETE CASCADE
            ) WITHOUT ROWID;

            CREATE TABLE IF NOT EXISTS url_analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email_id TEXT NOT NULL REFERENCES emails(email_id) ON DELETE CASCADE,
                url TEXT,
                resolved_url TEXT,
                risk_level TEXT,
                final_score REAL,
                rule_score REAL,
                ml_probability REAL,
                manual_review INTEGER NOT NULL DEFAULT 0,
                reasons_json TEXT NOT NULL DEFAULT '[]',
                error TEXT,
                analyzed_at TEXT,
                UNIQUE (email_id, url)
            );

            CREATE TABLE IF NOT EXISTS login_events (
                login_id TEXT PRIMARY KEY,
                user_id TEXT,
                timestamp TEXT,
                status TEXT,
                signal_count INTEGER,
                payload_json TEXT NOT NULL,
                analyzed_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS correlations (
                email_event_id TEXT NOT NULL,
                login_event_id TEXT NOT NULL,
                user_id TEXT,
                status TEXT,
                is_possible INTEGER NOT NULL DEFAULT 0,
                confidence_score REAL,
                time_difference_hours REAL,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (email_event_id, login_event_id)
            );
            CREATE INDEX IF NOT EXISTS correlations_by_login ON correlations(login_event_id);
            """
        )
        self._conn.commit()

    # ---------- Emails ----------
    def get_email_by_digest(self, raw_sha256: bytes) -> dict[str, Any] | None:
        """Look up an exact repeat without parsing the email or loading the model."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT emails.payload_json FROM email_fingerprints
                JOIN emails USING (email_id) WHERE raw_sha256 = ?
                """,
                (raw_sha256,),
            ).fetchone()
        return json.loads(row["payload_json"]) if row else None

    def save_email_analysis(
        self, result: Mapping[str, Any], *, raw_sha256: bytes | None = None
    ) -> bool:
        """Persist an analyzed-email payload. Returns False if email_id already exists."""
        email = result.get("email") or {}
        email_id = email.get("email_id") or result.get("email_id")
        if not email_id:
            raise ValueError("Analyzed email is missing email_id")

        payload_json = json.dumps(result, ensure_ascii=False)
        with self._lock:
            try:
                self._conn.execute("BEGIN")
                cursor = self._conn.execute(
                    """
                    INSERT OR IGNORE INTO emails (
                        email_id, message_id, user_id, sender, subject, timestamp,
                        risk_level, risk_score, review_required, needs_review,
                        analyzed_at, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        email_id,
                        email.get("message_id"),
                        result.get("user_id") or email.get("user_id"),
                        email.get("sender"),
                        email.get("subject"),
                        email.get("timestamp"),
                        result.get("risk_level"),
                        result.get("risk_score"),
                        1 if result.get("review_required") else 0,
                        1 if email.get("needs_review") else 0,
                        result.get("analyzed_at"),
                        payload_json,
                    ),
                )
                inserted = cursor.rowcount == 1
                if raw_sha256 is not None:
                    # Index legacy rows and alternate MIME encodings only after
                    # verifying their extracted content against the original.
                    existing = None if inserted else self.get_email(email_id)
                    if inserted or (existing is not None and existing.get("email") == email):
                        self._conn.execute(
                            "INSERT OR IGNORE INTO email_fingerprints (raw_sha256, email_id) VALUES (?, ?)",
                            (raw_sha256, email_id),
                        )
                if not inserted:
                    self._conn.commit()
                    return False

                for analysis in result.get("url_analyses") or []:
                    self._conn.execute(
                        """
                        INSERT OR REPLACE INTO url_analyses (
                            email_id, url, resolved_url, risk_level, final_score,
                            rule_score, ml_probability, manual_review, reasons_json,
                            error, analyzed_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            email_id,
                            analysis.get("url"),
                            analysis.get("resolved_url"),
                            analysis.get("risk_level"),
                            analysis.get("final_score"),
                            analysis.get("rule_score"),
                            analysis.get("ml_probability"),
                            1 if analysis.get("manual_review") else 0,
                            json.dumps(analysis.get("reasons") or [], ensure_ascii=False),
                            analysis.get("error"),
                            analysis.get("timestamp") or result.get("analyzed_at"),
                        ),
                    )
                self._conn.commit()
                return True
            except Exception:
                self._conn.rollback()
                raise

    def get_email(self, email_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM emails WHERE email_id = ?", (email_id,)
            ).fetchone()
        return json.loads(row["payload_json"]) if row else None

    def list_emails(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT email_id, user_id, sender, subject, timestamp, risk_level,
                       risk_score, review_required, needs_review, analyzed_at
                FROM emails
                ORDER BY rowid DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                **{key: row[key] for key in row.keys()},
                "review_required": bool(row["review_required"]),
                "needs_review": bool(row["needs_review"]),
            }
            for row in rows
        ]

    def list_email_analyses(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload_json FROM emails ORDER BY rowid ASC"
            ).fetchall()
        return [json.loads(row["payload_json"]) for row in rows]

    def known_email_ids(self) -> set[str]:
        with self._lock:
            rows = self._conn.execute("SELECT email_id FROM emails").fetchall()
        return {row["email_id"] for row in rows}

    # ---------- Login events ----------
    def save_login_events(self, results: list[Mapping[str, Any]]) -> int:
        created_at = _utc_now_iso()
        saved = 0
        with self._lock:
            try:
                self._conn.execute("BEGIN")
                for event in results:
                    result = with_login_ids(event)
                    previous = self._conn.execute(
                        "SELECT payload_json FROM login_events WHERE login_id = ?",
                        (result["login_id"],),
                    ).fetchone()
                    if previous is not None:
                        old = with_login_ids(
                            json.loads(previous["payload_json"]), stored_id=result["login_id"]
                        )
                        # Evidence can change even when the login remains an alert.
                        if old != result:
                            self._conn.execute(
                                "DELETE FROM correlations WHERE login_event_id = ?",
                                (old["event_id"],),
                            )
                    self._conn.execute(
                        """
                        INSERT OR REPLACE INTO login_events (
                            login_id, user_id, timestamp, status, signal_count,
                            payload_json, analyzed_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            result["login_id"],
                            result.get("user_id"),
                            result.get("timestamp"),
                            result.get("status"),
                            result.get("signal_count"),
                            json.dumps(result, ensure_ascii=False),
                            created_at,
                        ),
                    )
                    saved += 1
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
        return saved

    def list_login_events(self, limit: int | None = None) -> list[dict[str, Any]]:
        sql = "SELECT login_id, payload_json FROM login_events ORDER BY rowid ASC"
        params: tuple[Any, ...] = ()
        if limit is not None:
            sql += " LIMIT ?"
            params = (limit,)
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        # Legacy payloads can lack both identifiers even though the row has a key.
        return [
            with_login_ids(json.loads(row["payload_json"]), stored_id=row["login_id"])
            for row in rows
        ]

    # ---------- Correlations ----------
    def save_correlations(self, results: list[Mapping[str, Any]]) -> int:
        """Upsert a partial set without removing unrelated pairs."""
        with self._lock, self._conn:
            return self._write_correlations(results)

    def refresh_correlations(
        self,
        compute: Callable[[list[dict[str, Any]], list[dict[str, Any]]], list[dict[str, Any]]],
    ) -> list[dict[str, Any]]:
        """Replace the full result set, including when no candidates remain."""
        with self._lock, self._conn:
            # Prevent a concurrent correction between reading the inputs and publishing.
            self._conn.execute("BEGIN IMMEDIATE")
            results = compute(self.list_email_analyses(), self.list_login_events())
            self._conn.execute("DELETE FROM correlations")
            self._write_correlations(results)
            return results

    def _write_correlations(self, results: list[Mapping[str, Any]]) -> int:
        created_at = _utc_now_iso()
        saved = 0
        for result in results:
            email_event_id = result.get("email_event_id")
            login_event_id = result.get("login_event_id")
            if not email_event_id or not login_event_id:
                continue
            status = result.get("status")
            self._conn.execute(
                """
                INSERT OR REPLACE INTO correlations (
                    email_event_id, login_event_id, user_id, status,
                    is_possible, confidence_score, time_difference_hours,
                    payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(email_event_id),
                    str(login_event_id),
                    result.get("user_id"),
                    status,
                    1 if status == "Possible cross-channel correlation" else 0,
                    result.get("confidence_score"),
                    result.get("time_difference_hours"),
                    json.dumps(result, ensure_ascii=False),
                    created_at,
                ),
            )
            saved += 1
        return saved

    def list_correlations(self, only_possible: bool = False) -> list[dict[str, Any]]:
        sql = "SELECT payload_json FROM correlations"
        if only_possible:
            sql += " WHERE is_possible = 1"
        sql += " ORDER BY is_possible DESC, rowid ASC"
        with self._lock:
            rows = self._conn.execute(sql).fetchall()
        return [json.loads(row["payload_json"]) for row in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()

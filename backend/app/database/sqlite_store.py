"""Lightweight SQLite store for incidents, runbook metadata, chunks, and upload batches."""

from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Iterator, Optional

from app.core.config import get_settings


class SQLiteStore:
    """Thread-safe SQLite wrapper using per-operation connections."""

    def __init__(self, db_path: Optional[str] = None) -> None:
        self.db_path = db_path or get_settings().database_path
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS runbooks (
                    document_id TEXT PRIMARY KEY,
                    filename TEXT NOT NULL,
                    section_count INTEGER NOT NULL,
                    chunk_count INTEGER NOT NULL,
                    indexing_status TEXT NOT NULL,
                    uploaded_at TEXT NOT NULL,
                    security_warnings_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS runbook_chunks (
                    chunk_id TEXT PRIMARY KEY,
                    document_id TEXT NOT NULL,
                    document_name TEXT NOT NULL,
                    section_heading TEXT NOT NULL,
                    content TEXT NOT NULL,
                    source_location TEXT NOT NULL,
                    chunk_index INTEGER NOT NULL,
                    FOREIGN KEY (document_id) REFERENCES runbooks(document_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS upload_batches (
                    batch_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    files_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    affected_services_json TEXT NOT NULL,
                    anomaly_count INTEGER NOT NULL,
                    security_warning_count INTEGER NOT NULL,
                    source_files_json TEXT NOT NULL,
                    parsed_log_count INTEGER NOT NULL,
                    filtered_noise_count INTEGER NOT NULL,
                    relevant_logs_json TEXT NOT NULL,
                    report_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def save_upload_batch(self, batch_id: str, files: list[dict]) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO upload_batches (batch_id, created_at, files_json) VALUES (?, ?, ?)",
                (batch_id, now, json.dumps(files)),
            )

    def get_upload_batch(self, batch_id: str) -> Optional[list[dict]]:
        with self._connect() as conn:
            row = conn.execute("SELECT files_json FROM upload_batches WHERE batch_id = ?", (batch_id,)).fetchone()
            return json.loads(row["files_json"]) if row else None

    def save_runbook(self, meta: dict, chunks: list[dict]) -> None:
        with self._connect() as conn:
            # Replace existing runbook with the same filename to avoid stale duplicates
            existing = conn.execute("SELECT document_id FROM runbooks WHERE filename = ?", (meta["filename"],)).fetchall()
            for row in existing:
                conn.execute("DELETE FROM runbook_chunks WHERE document_id = ?", (row["document_id"],))
                conn.execute("DELETE FROM runbooks WHERE document_id = ?", (row["document_id"],))

            conn.execute(
                """
                INSERT INTO runbooks (
                    document_id, filename, section_count, chunk_count,
                    indexing_status, uploaded_at, security_warnings_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    meta["document_id"],
                    meta["filename"],
                    meta["section_count"],
                    meta["chunk_count"],
                    meta["indexing_status"],
                    meta["uploaded_at"],
                    json.dumps(meta.get("security_warnings", [])),
                ),
            )
            for idx, chunk in enumerate(chunks):
                conn.execute(
                    """
                    INSERT INTO runbook_chunks (
                        chunk_id, document_id, document_name, section_heading,
                        content, source_location, chunk_index
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        chunk["chunk_id"],
                        meta["document_id"],
                        chunk["document_name"],
                        chunk["section_heading"],
                        chunk["content"],
                        chunk["source_location"],
                        idx,
                    ),
                )

    def list_runbooks(self) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM runbooks ORDER BY uploaded_at DESC").fetchall()
            return [
                {
                    "document_id": r["document_id"],
                    "filename": r["filename"],
                    "section_count": r["section_count"],
                    "chunk_count": r["chunk_count"],
                    "indexing_status": r["indexing_status"],
                    "uploaded_at": r["uploaded_at"],
                    "security_warnings": json.loads(r["security_warnings_json"]),
                }
                for r in rows
            ]

    def get_runbook_by_filename(self, filename: str) -> Optional[dict]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM runbooks WHERE filename = ?", (filename,)).fetchone()
            return dict(row) if row else None

    def delete_runbook(self, document_id: str) -> bool:
        with self._connect() as conn:
            conn.execute("DELETE FROM runbook_chunks WHERE document_id = ?", (document_id,))
            cur = conn.execute("DELETE FROM runbooks WHERE document_id = ?", (document_id,))
            return cur.rowcount > 0

    def list_all_chunks(self) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM runbook_chunks ORDER BY document_name, chunk_index").fetchall()
            return [dict(r) for r in rows]

    def next_incident_id(self) -> str:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM incidents").fetchone()
            num = (row["cnt"] if row else 0) + 1
            return f"INC-{num:03d}"

    def save_incident(
        self,
        incident_id: str,
        report_dict: dict,
        source_files: list[str],
        parsed_log_count: int,
        filtered_noise_count: int,
        relevant_logs: list[dict],
    ) -> str:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO incidents (
                    incident_id, title, severity, status, confidence,
                    affected_services_json, anomaly_count, security_warning_count,
                    source_files_json, parsed_log_count, filtered_noise_count,
                    relevant_logs_json, report_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident_id,
                    report_dict["title"],
                    report_dict["severity"],
                    report_dict["status"],
                    float(report_dict["root_cause"]["confidence"]),
                    json.dumps(report_dict.get("affected_services", [])),
                    len(report_dict.get("anomalies", [])),
                    len(report_dict.get("security_warnings", [])),
                    json.dumps(source_files),
                    parsed_log_count,
                    filtered_noise_count,
                    json.dumps(relevant_logs[:250]),
                    json.dumps(report_dict),
                    now,
                ),
            )
        return now

    def list_incidents(self) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM incidents ORDER BY created_at DESC").fetchall()
            return [
                {
                    "incident_id": r["incident_id"],
                    "title": r["title"],
                    "severity": r["severity"],
                    "status": r["status"],
                    "confidence": r["confidence"],
                    "affected_services": json.loads(r["affected_services_json"]),
                    "anomaly_count": r["anomaly_count"],
                    "security_warning_count": r["security_warning_count"],
                    "created_at": r["created_at"],
                }
                for r in rows
            ]

    def get_incident(self, incident_id: str) -> Optional[dict]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
            if not row:
                return None
            return {
                "incident_id": row["incident_id"],
                "created_at": row["created_at"],
                "source_files": json.loads(row["source_files_json"]),
                "parsed_log_count": row["parsed_log_count"],
                "filtered_noise_count": row["filtered_noise_count"],
                "relevant_logs": json.loads(row["relevant_logs_json"]),
                "report": json.loads(row["report_json"]),
            }

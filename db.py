import os
import sqlite3
from urllib.parse import urlparse


class Database:
    def __init__(self, db_path: str):
        self.db_path = db_path
        self.resolved_path = self._resolve_sqlite_path(db_path)
        self._init_db()

    @staticmethod
    def _resolve_sqlite_path(db_path: str) -> str:
        if not db_path:
            raise ValueError("DATABASE_URL cannot be empty.")
        if "://" in db_path:
            parsed = urlparse(db_path)
            if parsed.scheme != "sqlite":
                raise ValueError(
                    f"Unsupported DATABASE_URL scheme '{parsed.scheme}'. Only 'sqlite:///' is supported."
                )
            raw_path = parsed.path
            if raw_path.startswith("/") and len(raw_path) > 1 and raw_path[1] == ".":
                raw_path = raw_path[1:]
            if not raw_path or raw_path == "/":
                raise ValueError("SQLite DATABASE_URL must include a file path.")
            return os.path.abspath(raw_path)
        return os.path.abspath(db_path)

    def db_pattern(self) -> str:
        return self.resolved_path

    def _init_db(self):
        with sqlite3.connect(self.db_pattern()) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS triage_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    error_signature TEXT,
                    context TEXT,
                    analysis TEXT,
                    log_source TEXT
                )
            """)

    def save_triage(self, signature: str, context: str, analysis: str, source: str):
        with sqlite3.connect(self.db_pattern()) as conn:
            conn.execute(
                "INSERT INTO triage_history (error_signature, context, analysis, log_source) VALUES (?, ?, ?, ?)",
                (signature, context, analysis, source),
            )

    def get_history(self, limit: int = 50):
        with sqlite3.connect(self.db_pattern()) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute(
                "SELECT * FROM triage_history ORDER BY timestamp DESC LIMIT ?",
                (limit,),
            )
            return [dict(row) for row in cursor.fetchall()]

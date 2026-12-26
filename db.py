import sqlite3
import datetime
import os

class Database:
    def __init__(self, db_path: str):
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        """Initializes the database and creates required tables."""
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

    def db_pattern(self):
        # Handle sqlite:/// prefix if present
        return self.db_path.replace("sqlite:///", "")

    def save_triage(self, signature: str, context: str, analysis: str, source: str):
        """Saves a triage result to the database."""
        with sqlite3.connect(self.db_pattern()) as conn:
            conn.execute(
                "INSERT INTO triage_history (error_signature, context, analysis, log_source) VALUES (?, ?, ?, ?)",
                (signature, context, analysis, source)
            )

    def get_history(self, limit: int = 50):
        """Retrieves recent triage history."""
        with sqlite3.connect(self.db_pattern()) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute(
                "SELECT * FROM triage_history ORDER BY timestamp DESC LIMIT ?",
                (limit,)
            )
            return [dict(row) for row in cursor.fetchall()]

if __name__ == "__main__":
    # Quick test
    db = Database("sqlite:///./test_triage.db")
    db.save_triage("Test Error", "Some context", "Analysis result", "test-source")
    print(f"History: {db.get_history()}")

import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, Optional


class TriageCache:
    def __init__(self, db_path: str = "triage_cache.db", ttl_seconds: int = 86400):
        self.db_path = Path(db_path)
        self.ttl_seconds = ttl_seconds
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS intel_cache (
                    provider TEXT NOT NULL,
                    ioc_type TEXT NOT NULL,
                    ioc_value TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY (provider, ioc_type, ioc_value)
                )
                """
            )
            cols = [r["name"] for r in conn.execute("PRAGMA table_info(intel_cache)").fetchall()]
            if "response_json" not in cols:
                conn.execute("DROP TABLE intel_cache")
                conn.execute(
                    """
                    CREATE TABLE intel_cache (
                        provider TEXT NOT NULL,
                        ioc_type TEXT NOT NULL,
                        ioc_value TEXT NOT NULL,
                        response_json TEXT NOT NULL,
                        created_at INTEGER NOT NULL,
                        PRIMARY KEY (provider, ioc_type, ioc_value)
                    )
                    """
                )
            conn.commit()

    def get(self, provider: str, ioc_type: str, ioc_value: str) -> Optional[Dict[str, Any]]:
        now = int(time.time())
        with self._connect() as conn:
            row = conn.execute(
                "SELECT response_json, created_at FROM intel_cache WHERE provider = ? AND ioc_type = ? AND ioc_value = ?",
                (provider, ioc_type, ioc_value),
            ).fetchone()
            if not row:
                return None
            if now - int(row["created_at"]) > self.ttl_seconds:
                conn.execute(
                    "DELETE FROM intel_cache WHERE provider = ? AND ioc_type = ? AND ioc_value = ?",
                    (provider, ioc_type, ioc_value),
                )
                conn.commit()
                return None
            try:
                return json.loads(row["response_json"])
            except json.JSONDecodeError:
                return None

    def set(self, provider: str, ioc_type: str, ioc_value: str, payload: Dict[str, Any]) -> None:
        now = int(time.time())
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO intel_cache (provider, ioc_type, ioc_value, response_json, created_at) VALUES (?, ?, ?, ?, ?)",
                (provider, ioc_type, ioc_value, json.dumps(payload), now),
            )
            conn.commit()

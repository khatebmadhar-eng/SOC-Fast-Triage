import os
import json
import sqlite3
from datetime import datetime, timedelta

DB_PATH = "triage_cache.db"
CACHE_TTL_HOURS = 24


def _get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ioc_cache (
            ioc TEXT NOT NULL,
            source TEXT NOT NULL,
            payload TEXT NOT NULL,
            cached_at TEXT NOT NULL,
            PRIMARY KEY (ioc, source)
        )
        """
    )
    conn.commit()
    return conn


def get_cached(ioc: str, source: str):
    """استرجاع نتيجة مخزنة مسبقاً إذا كانت ضمن مدة الصلاحية (24 ساعة)"""
    try:
        conn = _get_connection()
        cursor = conn.cursor()
        cursor.execute(
            "SELECT payload, cached_at FROM ioc_cache WHERE ioc = ? AND source = ?",
            (ioc, source),
        )
        row = cursor.fetchone()
        conn.close()

        if not row:
            return None

        payload_str, cached_at_str = row
        cached_time = datetime.fromisoformat(cached_at_str)
        if datetime.now() - cached_time > timedelta(hours=CACHE_TTL_HOURS):
            return None

        return json.loads(payload_str)
    except Exception:
        return None


def set_cached(ioc: str, source: str, data: dict):
    """حفظ نتيجة الفحص في قاعدة بيانات SQLite"""
    try:
        conn = _get_connection()
        now_str = datetime.now().isoformat()
        payload_str = json.dumps(data)
        conn.execute(
            """
            INSERT OR REPLACE INTO ioc_cache (ioc, source, payload, cached_at)
            VALUES (?, ?, ?, ?)
            """,
            (ioc, source, payload_str, now_str),
        )
        conn.commit()
        conn.close()
    except Exception:
        pass
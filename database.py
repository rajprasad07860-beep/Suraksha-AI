"""
database.py
----------------------------------------
Local SQLite storage for:
    1. Scam history — every message a user has analyzed, with the verdict.
    2. Community reports — messages users explicitly flag as scams,
       viewable by others (Truecaller-style crowd reporting).

IMPORTANT LIMITATION:
    SQLite here is a single local file (data/suraksha.db). It works
    perfectly for history on one device, and for demoing "community
    reporting" locally. But if this app is deployed to a host with an
    ephemeral filesystem (e.g. Streamlit Community Cloud's free tier),
    the file resets on every restart/redeploy — so reports wouldn't
    persist across users/sessions in production. A real multi-user
    community feature needs a hosted database (e.g. Postgres/Supabase).
    This module is written so swapping the storage backend later is a
    small, contained change (only this file needs to change).
"""

import sqlite3
import os
from datetime import datetime
from contextlib import contextmanager

DB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
DB_PATH = os.path.join(DB_DIR, "suraksha.db")


@contextmanager
def _get_connection():
    os.makedirs(DB_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    """Create tables if they don't exist yet. Safe to call every app startup."""
    with _get_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                message TEXT NOT NULL,
                rule_score INTEGER,
                rule_verdict TEXT,
                gemini_score INTEGER,
                gemini_verdict TEXT,
                created_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS community_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                message TEXT NOT NULL,
                category TEXT,
                reporter_note TEXT,
                created_at TEXT NOT NULL
            )
        """)


def add_history_entry(message: str, rule_result: dict, gemini_result: dict | None = None) -> int:
    """Save one analysis to history. Returns the new row's id."""
    with _get_connection() as conn:
        cur = conn.execute(
            """
            INSERT INTO history (message, rule_score, rule_verdict, gemini_score, gemini_verdict, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                message.strip(),
                rule_result.get("risk_score"),
                rule_result.get("verdict"),
                (gemini_result or {}).get("risk_score"),
                (gemini_result or {}).get("verdict"),
                datetime.now().isoformat(timespec="seconds"),
            ),
        )
        return cur.lastrowid


def get_history(limit: int = 50) -> list[dict]:
    """Return the most recent history entries, newest first."""
    with _get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM history ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(row) for row in rows]


def clear_history():
    """Delete all history entries (user-initiated reset)."""
    with _get_connection() as conn:
        conn.execute("DELETE FROM history")


def add_community_report(message: str, category: str = "Other", reporter_note: str = "") -> int:
    """Submit a message to the shared community scam report list."""
    with _get_connection() as conn:
        cur = conn.execute(
            """
            INSERT INTO community_reports (message, category, reporter_note, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (message.strip(), category, reporter_note.strip(), datetime.now().isoformat(timespec="seconds")),
        )
        return cur.lastrowid


def get_community_reports(limit: int = 50) -> list[dict]:
    """Return the most recent community-reported scams, newest first."""
    with _get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM community_reports ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(row) for row in rows]


def search_community_reports(keyword: str, limit: int = 20) -> list[dict]:
    """Simple keyword search across community reports (for 'has this been seen before')."""
    with _get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM community_reports WHERE message LIKE ? ORDER BY id DESC LIMIT ?",
            (f"%{keyword}%", limit),
        ).fetchall()
        return [dict(row) for row in rows]


if __name__ == "__main__":
    # Self-test: exercise every function against a throwaway temp DB.
    import tempfile

    DB_DIR = tempfile.mkdtemp()
    DB_PATH = os.path.join(DB_DIR, "test.db")

    init_db()
    print("Tables created OK")

    hid = add_history_entry(
        "Test scam message with OTP",
        {"risk_score": 80, "verdict": "High Risk"},
        {"risk_score": 90, "verdict": "High Risk"},
    )
    print("History entry added, id =", hid)

    history = get_history()
    assert len(history) == 1, "expected 1 history row"
    assert history[0]["rule_score"] == 80
    print("get_history OK:", history[0])

    rid = add_community_report("Fake KYC message asking for OTP", category="KYC Scam", reporter_note="Received via SMS")
    print("Community report added, id =", rid)

    reports = get_community_reports()
    assert len(reports) == 1
    print("get_community_reports OK:", reports[0])

    found = search_community_reports("KYC")
    assert len(found) == 1
    print("search_community_reports OK:", found[0])

    clear_history()
    assert len(get_history()) == 0
    print("clear_history OK")

    print("\nAll database self-tests passed.")

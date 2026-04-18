from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any


DB_PATH = Path(__file__).with_name("site_a_sqli.db")


def _connect() -> sqlite3.Connection:
    return sqlite3.connect(DB_PATH)


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = _connect()
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS customer_records (
                id INTEGER PRIMARY KEY,
                customer_name TEXT NOT NULL,
                email TEXT NOT NULL,
                subscription_plan TEXT NOT NULL,
                internal_note TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            INSERT OR REPLACE INTO users (id, username, password)
            VALUES (1, 'admin', ?)
            """,
            ("secret123",),
        )
        conn.executemany(
            """
            INSERT OR REPLACE INTO customer_records (id, customer_name, email, subscription_plan, internal_note)
            VALUES (?, ?, ?, ?, ?)
            """,
            [
                (1, "Aigerim T.", "aigerim@example.local", "Enterprise", "Priority renewal; finance approval pending."),
                (2, "Daniyar S.", "daniyar@example.local", "Business", "Support ticket references internal rollout keys."),
                (3, "Miras K.", "miras@example.local", "Starter", "Requested export of billing archive."),
            ],
        )
        conn.commit()
    finally:
        conn.close()


def get_connection() -> sqlite3.Connection:
    return _connect()


def validate_user(username: str, password: str) -> dict[str, Any] | None:
    conn = _connect()
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            "SELECT id, username FROM users WHERE username = ? AND password = ?",
            (username, password),
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        return None
    return {"id": int(row["id"]), "username": str(row["username"])}


def validate_user_unsafe(username: str, password: str) -> tuple[dict[str, Any] | None, str]:
    """
    Educationally unsafe SQL query used only for demo purposes when guards are disabled.
    DO NOT reuse outside the demo environment.
    """
    query = f"SELECT id, username FROM users WHERE username = '{username}' AND password = '{password}'"
    conn = _connect()
    conn.row_factory = sqlite3.Row
    row = None
    try:
        row = conn.execute(query).fetchone()
    except sqlite3.Error:
        row = None
    finally:
        conn.close()
    if row is None:
        return None, query
    return {"id": int(row["id"]), "username": str(row["username"])}, query


def list_customer_records() -> list[dict[str, Any]]:
    conn = _connect()
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            """
            SELECT id, customer_name, email, subscription_plan, internal_note
            FROM customer_records
            ORDER BY id
            """
        ).fetchall()
    finally:
        conn.close()
    return [
        {
            "id": int(row["id"]),
            "customer_name": str(row["customer_name"]),
            "email": str(row["email"]),
            "subscription_plan": str(row["subscription_plan"]),
            "internal_note": str(row["internal_note"]),
        }
        for row in rows
    ]

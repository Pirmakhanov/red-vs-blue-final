from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from pathlib import Path


DB_PATH = Path(__file__).with_name("site_b_idor.db")


@dataclass
class Profile:
    id: int
    owner_id: int
    name: str
    secret: str


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = _connect()
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS profiles (
                id INTEGER PRIMARY KEY,
                owner_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                secret TEXT NOT NULL
            )
            """
        )
        conn.executemany(
            """
            INSERT OR REPLACE INTO profiles (id, owner_id, name, secret)
            VALUES (?, ?, ?, ?)
            """,
            [
                (1, 1, "Alice", "alice-top-secret"),
                (2, 2, "Bob", "bob-top-secret"),
            ],
        )
        conn.commit()
    finally:
        conn.close()


def get_profile(profile_id: int) -> Profile | None:
    conn = _connect()
    try:
        row = conn.execute(
            "SELECT id, owner_id, name, secret FROM profiles WHERE id = ?",
            (profile_id,),
        ).fetchone()
    finally:
        conn.close()

    if row is None:
        return None
    return Profile(
        id=int(row["id"]),
        owner_id=int(row["owner_id"]),
        name=str(row["name"]),
        secret=str(row["secret"]),
    )


def list_profiles() -> list[Profile]:
    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT id, owner_id, name, secret FROM profiles ORDER BY id"
        ).fetchall()
    finally:
        conn.close()
    return [
        Profile(
            id=int(row["id"]),
            owner_id=int(row["owner_id"]),
            name=str(row["name"]),
            secret=str(row["secret"]),
        )
        for row in rows
    ]

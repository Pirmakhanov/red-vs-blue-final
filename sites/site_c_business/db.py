from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any


DB_PATH = Path(__file__).with_name("site_c_business.db")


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
            CREATE TABLE IF NOT EXISTS coupons (
                coupon_id TEXT PRIMARY KEY,
                discount REAL NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS products (
                id INTEGER PRIMARY KEY,
                title TEXT NOT NULL,
                price REAL NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS coupon_uses (
                user_id TEXT NOT NULL,
                coupon_id TEXT NOT NULL,
                used_at TEXT NOT NULL,
                PRIMARY KEY (user_id, coupon_id)
            )
            """
        )
        conn.execute(
            """
            INSERT OR REPLACE INTO coupons (coupon_id, discount)
            VALUES ('SAVE10', 10.0)
            """
        )
        conn.executemany(
            """
            INSERT OR REPLACE INTO products (id, title, price)
            VALUES (?, ?, ?)
            """,
            [
                (1, "Security Training Bundle", 99.0),
                (2, "Red Team Lab Access", 149.0),
                (3, "Blue Team Playbook", 79.0),
            ],
        )
        conn.commit()
    finally:
        conn.close()


def get_coupon(coupon_id: str) -> dict[str, Any] | None:
    conn = _connect()
    try:
        row = conn.execute(
            "SELECT coupon_id, discount FROM coupons WHERE coupon_id = ?",
            (coupon_id,),
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        return None
    return {"coupon_id": str(row["coupon_id"]), "discount": float(row["discount"])}


def has_coupon_use(user_id: str, coupon_id: str) -> bool:
    conn = _connect()
    try:
        row = conn.execute(
            "SELECT 1 FROM coupon_uses WHERE user_id = ? AND coupon_id = ?",
            (user_id, coupon_id),
        ).fetchone()
    finally:
        conn.close()
    return row is not None


def record_coupon_use(user_id: str, coupon_id: str, used_at: str = "") -> None:
    conn = _connect()
    try:
        conn.execute(
            "INSERT OR IGNORE INTO coupon_uses (user_id, coupon_id, used_at) VALUES (?, ?, ?)",
            (user_id, coupon_id, used_at),
        )
        conn.commit()
    finally:
        conn.close()


def list_coupons() -> list[dict[str, Any]]:
    conn = _connect()
    try:
        rows = conn.execute("SELECT coupon_id, discount FROM coupons ORDER BY coupon_id").fetchall()
    finally:
        conn.close()
    return [{"coupon_id": str(row["coupon_id"]), "discount": float(row["discount"])} for row in rows]


def list_products() -> list[dict[str, Any]]:
    conn = _connect()
    try:
        rows = conn.execute("SELECT id, title, price FROM products ORDER BY id").fetchall()
    finally:
        conn.close()
    return [{"id": int(row["id"]), "title": str(row["title"]), "price": float(row["price"])} for row in rows]


def list_coupon_uses(user_id: str | None = None) -> list[dict[str, Any]]:
    conn = _connect()
    try:
        if user_id:
            rows = conn.execute(
                "SELECT user_id, coupon_id, used_at FROM coupon_uses WHERE user_id = ? ORDER BY used_at DESC",
                (user_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT user_id, coupon_id, used_at FROM coupon_uses ORDER BY used_at DESC"
            ).fetchall()
    finally:
        conn.close()
    return [
        {
            "user_id": str(row["user_id"]),
            "coupon_id": str(row["coupon_id"]),
            "used_at": str(row["used_at"]),
        }
        for row in rows
    ]

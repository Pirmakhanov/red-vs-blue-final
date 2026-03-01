import argparse
import os
import sqlite3
from pathlib import Path

DEFAULT_DB_PATH = Path(__file__).with_name("users.db")


def resolve_db_path(db_path: str | Path | None = None) -> Path:
    if db_path:
        return Path(db_path)

    env_db_path = os.getenv("DB_PATH")
    if env_db_path:
        return Path(env_db_path)

    return DEFAULT_DB_PATH


def init_db(db_path: str | Path | None = None) -> Path:
    target_db = resolve_db_path(db_path)
    target_db.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(target_db)
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE,
                password TEXT
            )
            """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS orders (
                id INTEGER PRIMARY KEY,
                owner_user_id INTEGER NOT NULL,
                item TEXT NOT NULL,
                total_cents INTEGER NOT NULL,
                FOREIGN KEY (owner_user_id) REFERENCES users(id)
            )
            """
        )

        users = [
            ("admin", "secret123"),
            ("analyst", "blue123"),
        ]
        for username, password in users:
            cursor.execute(
                "INSERT OR IGNORE INTO users (username, password) VALUES (?, ?)",
                (username, password),
            )

        cursor.execute("SELECT id FROM users WHERE username = ?", ("admin",))
        admin_row = cursor.fetchone()
        cursor.execute("SELECT id FROM users WHERE username = ?", ("analyst",))
        analyst_row = cursor.fetchone()

        if admin_row is None or analyst_row is None:
            raise RuntimeError("Seed users were not created")

        orders = [
            (101, admin_row[0], "admin-laptop", 249900),
            (202, analyst_row[0], "analyst-token", 9900),
        ]
        cursor.executemany(
            "INSERT OR IGNORE INTO orders (id, owner_user_id, item, total_cents) VALUES (?, ?, ?, ?)",
            orders,
        )
        conn.commit()
    finally:
        conn.close()

    return target_db


def main():
    parser = argparse.ArgumentParser(description="Initialize SQLite DB for Red vs Blue demo.")
    parser.add_argument("--db-path", default=None, help="Override DB path. Defaults to DB_PATH env or app/users.db.")
    args = parser.parse_args()

    target_db = init_db(args.db_path)
    print(f"OK: users.db created and seeded at {target_db}")


if __name__ == "__main__":
    main()

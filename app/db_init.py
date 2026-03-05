import os
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).with_name("users.db")
SEED_ADMIN_PASSWORD = os.getenv("SEED_ADMIN_PASSWORD", "secret123")

def init_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    # пример таблицы (можешь подстроить под ваш проект)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL
    )
    """)

    # seed (чтобы было что тестировать)
    cur.execute(
        """
        INSERT INTO users(username, password) VALUES(?, ?)
        ON CONFLICT(username) DO UPDATE SET password=excluded.password
        """,
        ("admin", SEED_ADMIN_PASSWORD),
    )
    cur.execute(
        """
        INSERT INTO users(username, password) VALUES(?, ?)
        ON CONFLICT(username) DO UPDATE SET password=excluded.password
        """,
        ("user", "user123"),
    )

    conn.commit()
    conn.close()
    print(f"[OK] DB initialized: {DB_PATH}")

if __name__ == "__main__":
    init_db()

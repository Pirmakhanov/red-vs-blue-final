from flask import Flask, request
import sqlite3
from pathlib import Path

app = Flask(__name__)
BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = Path(__file__).with_name("users.db")
LOG_PATH = BASE_DIR / "logs" / "server.log"

def get_db_connection():
    return sqlite3.connect(DB_PATH)

@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username")
    password = request.form.get("password")

    # Защита от SQL-инъекций: параметризованный запрос
    query = "SELECT id FROM users WHERE username=? AND password=?"
    params = (username, password)
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(query, params)
        user = cursor.fetchone()
    finally:
        conn.close()

    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(LOG_PATH, "a", encoding="utf-8") as log:
        log.write(f"[LOGIN] SQL-запрос: {query} | params={params}\n")

    if user:
        return "OK: login successful", 200
    return "ERR: invalid username or password", 401

if __name__ == "__main__":
    app.run(port=5000)

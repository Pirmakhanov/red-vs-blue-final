import sqlite3
from pathlib import Path
 
@app.get("/health")
def health():
    return {"status": "ok"}, 200


def init_db():
    db_path = Path(__file__).with_name("users.db")
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    # Создание таблицы пользователей
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT
        )
    """)
     

     
    # Добавим одного пользователя
    cursor.execute("INSERT OR IGNORE INTO users (username, password) VALUES (?, ?)", ("admin", "secret123"))

    conn.commit()
    conn.close()
    print("OK: users.db created and seeded")

if __name__ == "__main__":
    init_db()

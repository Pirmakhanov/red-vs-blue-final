import os

import pytest
import requests

SEED_ADMIN_PASSWORD = os.getenv("SEED_ADMIN_PASSWORD", "secret123")
pytestmark = pytest.mark.integration


def test_sql_injection_blocked():
    url = "http://localhost:5000/login"
    payload = {
        "username": "admin",
        "password": "' OR '1'='1"
    }
    response = requests.post(url, data=payload)

    assert response.status_code == 401, "SQL-инъекция всё ещё работает!"

def test_valid_login_works():
    url = "http://localhost:5000/login"
    payload = {
        "username": "admin",
        "password": SEED_ADMIN_PASSWORD
    }
    response = requests.post(url, data=payload)

    assert response.status_code == 200, "Корректный логин не проходит!"

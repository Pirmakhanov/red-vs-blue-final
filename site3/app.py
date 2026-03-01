import os

from flask import Flask

app = Flask(__name__)


def resolve_service_name() -> str:
    return os.getenv("SERVICE_NAME", "site3")


def resolve_service_version() -> str:
    return os.getenv("SERVICE_VERSION", "1.0.0")


@app.get("/health")
def health():
    return {
        "service": resolve_service_name(),
        "status": "ok",
        "version": resolve_service_version(),
    }, 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)

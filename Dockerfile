FROM python:3.11-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /workspace

COPY requirements.txt requirements-dev.txt ./

RUN pip install --upgrade pip && \
    pip install -r requirements.txt && \
    pip install -r requirements-dev.txt

COPY . .


FROM base AS site1-runtime
CMD ["python", "sites/site_a_sqli/app.py"]


FROM base AS site2-runtime
CMD ["python", "sites/site_b_idor/app.py"]


FROM base AS site3-runtime
CMD ["python", "sites/site_c_business/app.py"]


FROM base AS metrics-runtime
CMD ["uvicorn", "metrics_service.main:app", "--host", "0.0.0.0", "--port", "8000"]


FROM base AS red-runtime
CMD ["python", "red_agent/sql_attack.py"]


FROM base AS blue-runtime
CMD ["python", "-u", "-m", "blue_agent.agent", "autopilot", "--log", "logs/server.log", "--out", "logs/one_button", "--run-id", "blue_default", "--interval", "2"]

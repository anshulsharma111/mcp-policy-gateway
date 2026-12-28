FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DEMO_MODE=replay \
    PORT=8080 \
    AUDIT_DB_PATH=/tmp/audit.db

WORKDIR /app

RUN useradd --create-home --uid 10001 appuser

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY gateway ./gateway
COPY benchmark ./benchmark
COPY dashboard ./dashboard

RUN mkdir -p /tmp /app/data && chown -R appuser:appuser /app /tmp

USER appuser
EXPOSE 8080

CMD ["sh", "-c", "uvicorn gateway.main:app --host 0.0.0.0 --port ${PORT:-8080}"]

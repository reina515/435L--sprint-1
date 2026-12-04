# Security Reports service
# Build from the PROJECT ROOT (the service imports shared/):
#   docker build -f report_service/Dockerfile -t report-service:sprint2 .
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# dependencies first, so this layer is cached until requirements.txt changes
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# only what this service needs: shared code, the schema, the service itself
COPY shared ./shared
COPY database/schema.sql ./database/schema.sql
COPY report_service ./report_service

# runs as a normal user; /data is the volume that holds the SQLite database
RUN useradd --system --uid 10001 --no-create-home appuser \
    && mkdir -p /data /app/logs \
    && chown -R appuser /data /app/logs
USER appuser

# NO secrets here: JWT_SECRET, FERNET_KEY, HMAC_KEY and SERVICE_API_KEY are passed at run time
# (docker compose env_file / docker run --env-file), never stored in the image.
ENV HOST=0.0.0.0 \
    DATABASE_PATH=/data/security.db

EXPOSE 5006
VOLUME ["/data"]

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:5006/ready', timeout=2).status == 200 else 1)"

CMD ["python", "report_service/app.py"]

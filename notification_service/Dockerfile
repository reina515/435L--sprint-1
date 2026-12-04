# docker image for the notification service, build it from the project folder:
# docker build -t reina/notification_service:2.0.0 -f notification_service/Dockerfile .
FROM python:3.11-slim

# the secrets are not put in the image, they come from the .env file when it runs
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    HOST=0.0.0.0 \
    DATABASE_PATH=/app/data/security.db

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# only copy what the service needs
COPY shared/ ./shared/
COPY database/ ./database/
COPY notification_service/ ./notification_service/

# run as a normal user, the database and logs folders are volumes
RUN useradd --uid 10001 --user-group --create-home appuser && mkdir -p /app/data /app/logs && chown -R appuser /app
USER appuser

EXPOSE 5008
CMD ["python", "notification_service/app.py"]

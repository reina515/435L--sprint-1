import json
import os
import smtplib
from dataclasses import dataclass
from email.message import EmailMessage

from shared.config import PROJECT_ROOT
from shared.security import utc_now


# what a provider gives back after trying to send
@dataclass
class DeliveryResult:
    ok: bool
    channel: str
    destination: str
    detail: str


# fake email provider, it writes the message in an outbox file instead of really sending it
class MockEmailProvider:
    channel = "mock-email"

    def __init__(self):
        self.outbox = os.getenv(
            "NOTIFICATION_OUTBOX",
            os.path.join(PROJECT_ROOT, "notification_service", "outbox", "outbox.jsonl"))

    def send(self, destination, title, message):
        # if the address has fail in it we act like the provider refused it
        if "fail" in destination.lower():
            return DeliveryResult(False, self.channel, destination,
                                  "simulated provider failure (destination rejected)")
        os.makedirs(os.path.dirname(self.outbox), exist_ok=True)
        with open(self.outbox, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"to": destination, "title": title,
                                 "message": message, "sent_at": utc_now()}) + "\n")
        return DeliveryResult(True, self.channel, destination, "written to outbox")


# prints the notification in the console
class ConsoleProvider:
    channel = "console"

    def send(self, destination, title, message):
        print(f"[NOTIFY -> {destination}] {title}: {message}", flush=True)
        return DeliveryResult(True, self.channel, destination, "printed to console")


# sends a real email, the smtp settings and password come from the .env file
class SMTPEmailProvider:
    channel = "smtp-email"

    def __init__(self):
        self.host = os.getenv("SMTP_HOST")
        self.port = int(os.getenv("SMTP_PORT", "587"))
        self.username = os.getenv("SMTP_USERNAME")
        self.password = os.getenv("SMTP_PASSWORD")
        self.sender = os.getenv("SMTP_FROM", "no-reply@sidr.local")
        self.use_tls = os.getenv("SMTP_USE_TLS", "true").lower() == "true"

    def send(self, destination, title, message):
        if not self.host:
            return DeliveryResult(False, self.channel, destination,
                                  "SMTP is not configured (set SMTP_HOST and credentials)")
        try:
            email = EmailMessage()
            email["Subject"] = title
            email["From"] = self.sender
            email["To"] = destination
            email.set_content(message)
            with smtplib.SMTP(self.host, self.port, timeout=10) as server:
                if self.use_tls:
                    server.starttls()
                if self.username:
                    server.login(self.username, self.password or "")
                server.send_message(email)
            return DeliveryResult(True, self.channel, destination, "accepted by SMTP server")
        except Exception as exc:
            return DeliveryResult(False, self.channel, destination,
                                  f"SMTP delivery failed: {type(exc).__name__}: {str(exc)[:160]}")


# picks the provider from NOTIFICATION_PROVIDER, mock is the default
def get_provider():
    name = os.getenv("NOTIFICATION_PROVIDER", "mock").lower()
    if name == "smtp":
        return SMTPEmailProvider()
    if name == "console":
        return ConsoleProvider()
    return MockEmailProvider()

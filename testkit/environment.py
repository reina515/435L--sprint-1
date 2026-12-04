"""
Test-only configuration. Call ``configure()`` before importing anything from ``shared``.

python-dotenv never overrides variables that already exist, so the values set here win over .env.
Nothing in here is a real secret: keys are generated per test session and thrown away.
"""
import os
import secrets
import sys
import tempfile

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

# one throw-away folder per test session (session database, log files)
SESSION_DIR = tempfile.mkdtemp(prefix="sprint2-tests-")


def _test_settings():
    from cryptography.fernet import Fernet
    return {
        "STUDENT_NAME": "Automated Test Run",
        "JWT_SECRET": secrets.token_urlsafe(48),
        "FERNET_KEY": Fernet.generate_key().decode(),
        "HMAC_KEY": secrets.token_urlsafe(48),
        "SERVICE_API_KEY": secrets.token_urlsafe(32),
        "JWT_EXPIRES_MINUTES": "60",
        "DATABASE_PATH": os.path.join(SESSION_DIR, "session.db"),
        "HOST": "127.0.0.1",
        "USE_HTTPS": "false",
        "FLASK_DEBUG": "false",
        "SERVICE_TIMEOUT_SECONDS": "1",
    }


_configured = False


def configure():
    """Point the whole project at a temporary database and throw-away secrets (idempotent)."""
    global _configured
    if _configured:
        return
    if "shared.config" in sys.modules:
        raise RuntimeError("testkit.environment.configure() must run before 'shared' is imported")
    if PROJECT_ROOT not in sys.path:
        sys.path.insert(0, PROJECT_ROOT)
    os.environ.update(_test_settings())

    # service log files go to the session folder instead of the project's logs/ folder
    import shared.app_factory as app_factory
    app_factory.LOG_DIR = os.path.join(SESSION_DIR, "logs")
    _configured = True

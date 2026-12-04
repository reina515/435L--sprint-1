# settings shared by the pytest suites of my three services.
# bootstrap() has to run before any project file is imported. it points the services to a temporary
# database with fake secrets, so running the tests can never touch database/security.db or the keys
# in .env (python-dotenv does not override variables that are already set)
import os
import tempfile


# creates the temp folder and sets the fake environment, returns the folder
def bootstrap():
    from cryptography.fernet import Fernet
    tmp = tempfile.mkdtemp(prefix="sprint2_tests_")
    os.environ.update({
        "DATABASE_PATH": os.path.join(tmp, "test_security.db"),
        "JWT_SECRET": "test-jwt-secret-not-the-real-one-0123456789",
        "FERNET_KEY": Fernet.generate_key().decode(),
        "HMAC_KEY": "test-hmac-key-0123456789abcdef0123456789",
        "SERVICE_API_KEY": "test-service-key",
        "STUDENT_NAME": "Hamed Bou Saleh",
        "RATE_LIMIT_ENABLED": "false",  # the rate limit tests turn it on themselves
        "ENABLE_FAULT_INJECTION": "true",
        "CB_FAILURE_THRESHOLD": "3",
        "CB_RECOVERY_SECONDS": "30",
        "SERVICE_TIMEOUT_SECONDS": "1",
    })
    return tmp

# extra stuff that create_app adds to every service:
# - /ready checks the database and the services this one needs
# - the 429 answer for the rate limiter and the X-RateLimit headers
# - a locked database gives 503 instead of 500
# - fault injection so i can show a real 500 / 503 in the demo (only works when
#   ENABLE_FAULT_INJECTION=true in .env and the request has the internal service key)
import logging
import os
import sqlite3

from flask import g, request

from shared.auth import is_service_request
from shared.circuit_breaker import CircuitOpenError, registry
from shared.db import get_db
from shared.errors import RateLimitExceeded, error_response, service_unavailable
from shared.service_client import ServiceClient

log = logging.getLogger("hardening")
# if the sqlite error message has one of these words the database is just busy, not broken
UNAVAILABLE_HINTS = ("locked", "unable to open", "busy")


def _flag(name):
    return os.getenv(name, "false").strip().lower() in ("1", "true", "yes", "on")


# dependencies: list of {"name", "url", "required"}; required ones decide if the service is ready
def install(app, service_name, dependencies=None):
    dependencies = dependencies or []
    log_ = logging.getLogger(service_name)

    # demo only: the header X-Inject-Fault makes the service fail on purpose
    @app.before_request
    def inject_fault():
        fault = request.headers.get("X-Inject-Fault")
        if not fault or not _flag("ENABLE_FAULT_INJECTION") or not is_service_request():
            return None
        if fault == "unexpected":
            raise RuntimeError("injected unexpected failure (password=secret-should-not-leak)")
        if fault == "db_error":
            raise sqlite3.DatabaseError("injected database failure at /var/db/secret/path")
        if fault == "db_unavailable":
            raise sqlite3.OperationalError("database is locked")
        return None

    @app.after_request
    def rate_headers(response):
        for key, value in g.get("rate_headers", {}).items():
            response.headers[key] = value
        return response

    @app.errorhandler(RateLimitExceeded)
    def handle_rate_limit(e):
        resp, code = error_response(
            f"Too many requests: limit is {e.limit} per {e.window}s for '{e.scope}' endpoints",
            429, {"retry_after_seconds": e.retry_after})
        resp.headers["Retry-After"] = str(e.retry_after)
        return resp, code

    # the circuit is open so we do not even try the other service, answer 503 right away
    @app.errorhandler(CircuitOpenError)
    def handle_circuit_open(e):
        resp, code = service_unavailable(
            f"Dependency '{e.name}' is temporarily unavailable (circuit open), try again later")
        resp.headers["Retry-After"] = str(max(1, int(e.retry_after)))
        return resp, code

    @app.errorhandler(sqlite3.OperationalError)
    def handle_db_operational(e):
        log_.exception("Database operational error: %s", e)
        if any(h in str(e).lower() for h in UNAVAILABLE_HINTS):
            return service_unavailable("The database is temporarily unavailable, please retry")
        return error_response("A database error occurred", 500)

    # /health only says the process is running, /ready says if it can really work
    @app.route("/ready", methods=["GET"])
    def ready():
        checks, ready_ = {}, True
        try:
            conn = get_db()
            try:
                conn.execute("SELECT 1").fetchone()
            finally:
                conn.close()
            checks["database"] = {"status": "up", "required": True}
        except Exception as exc:
            log_.warning("Readiness: database check failed: %s", exc)
            checks["database"] = {"status": "down", "required": True}
            ready_ = False
        for dep in dependencies:
            status, _ = ServiceClient(dep["url"]).get("/health")
            up = status == 200
            checks[dep["name"]] = {"status": "up" if up else "down", "required": dep.get("required", True)}
            if not up and dep.get("required", True):
                ready_ = False
        # an optional service being down only makes the status "degraded", the service still works
        degraded = any(c["status"] == "down" and not c["required"] for c in checks.values())
        circuits = [b.snapshot() for b in registry.values()]
        body = {"service": service_name, "checks": checks, "circuit_breakers": circuits}
        if not ready_:
            resp, code = error_response("Service is not ready: a required dependency is down", 503, body)
            return resp, code
        return {"status": "success", "message": "Service is ready" + (" (degraded)" if degraded else ""),
                "data": body}, 200

    @app.route("/circuit", methods=["GET"])
    def circuits():
        return {"status": "success", "data": [b.snapshot() for b in registry.values()]}, 200

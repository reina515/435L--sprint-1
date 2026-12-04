"""
Incomplete Workflow Alerts - shared part (Sprint 2 enhancement)
Implemented by: Hayam Itani

The Incident service finds incidents left unassigned and investigations that have stalled; the Playbook
service finds response steps that could start but are still Pending. Both use this module to:
  * read the time limits (minutes, from .env),
  * send each alert to the person responsible ONCE and remember it in the workflow_alerts table,
  * list the alerts that were sent,
  * optionally run the check by themselves every few minutes.

Sending once ("claim, then notify"):
  1. The alert row is inserted first. UNIQUE (alert_type, item_id, user_id, since) lets only one check
     insert it, even when two checks run at the same moment; the other one reports "already sent".
  2. The notification is sent through the Notification service ("System Notification").
  3. If it could not be sent, the row is deleted again, so the next check tries again.
"since" is when the waiting started. New activity gives a new "since", so an item that gets stuck again
is reported again, but the same wait is never reported twice.

Settings (.env, optional, whole minutes):
  WORKFLOW_UNASSIGNED_MINUTES     default 240  (4 hours) incident still without an analyst
  WORKFLOW_STALLED_MINUTES        default 1440 (1 day)   assigned, unfinished incident with no activity
  WORKFLOW_PENDING_STEP_MINUTES   default 1440 (1 day)   response step ready to start but still Pending
  WORKFLOW_CHECK_EVERY_MINUTES    default 0 (off)        > 0: each service also runs its check by itself
"""
import logging
import os
import threading
import time
from datetime import datetime, timedelta

import shared.config  # noqa: F401  (loads .env before the settings below are read)
from shared.concurrency import run_concurrently
from shared.db import get_db
from shared.notification_client import notify
from shared.permissions import ADMIN
from shared.user_client import UserServiceUnavailable, get_users_by_role

log = logging.getLogger("workflow_alerts")

UNASSIGNED_INCIDENT = "UNASSIGNED_INCIDENT"
STALLED_INVESTIGATION = "STALLED_INVESTIGATION"
PENDING_RESPONSE_STEP = "PENDING_RESPONSE_STEP"
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


def _minutes(name, default, minimum=1):
    """A whole number of minutes from .env; a wrong value stops the service with a clear message."""
    raw = os.getenv(name, str(default)).strip()
    if not raw.isdigit() or int(raw) < minimum:
        raise RuntimeError(f"Setting '{name}' must be a whole number of minutes, at least {minimum} (got '{raw}')")
    return int(raw)


LIMITS = {
    UNASSIGNED_INCIDENT: _minutes("WORKFLOW_UNASSIGNED_MINUTES", 240),
    STALLED_INVESTIGATION: _minutes("WORKFLOW_STALLED_MINUTES", 1440),
    PENDING_RESPONSE_STEP: _minutes("WORKFLOW_PENDING_STEP_MINUTES", 1440),
}
CHECK_EVERY_MINUTES = _minutes("WORKFLOW_CHECK_EVERY_MINUTES", 0, minimum=0)


def cutoff(alert_type, now):
    """Items waiting since this time or earlier are late.

    :param alert_type: one of the three alert types
    :type alert_type: str
    :param now: current UTC time, 'YYYY-MM-DD HH:MM:SS'
    :type now: str
    :rtype: str
    """
    moment = datetime.strptime(now, TIME_FORMAT) - timedelta(minutes=LIMITS[alert_type])
    return moment.strftime(TIME_FORMAT)


def waiting_minutes(since, now):
    """Whole minutes between since and now."""
    return int((datetime.strptime(now, TIME_FORMAT) - datetime.strptime(since, TIME_FORMAT)).total_seconds() // 60)


def describe_wait(minutes):
    """1500 -> '1 day 1 hour', 300 -> '5 hours', 45 -> '45 minutes' (for the notification text)."""
    days, rest = divmod(minutes, 1440)
    hours, mins = divmod(rest, 60)
    parts = [f"{n} {word}{'s' if n != 1 else ''}" for n, word in ((days, "day"), (hours, "hour")) if n]
    if not parts:
        parts = [f"{mins} minute{'s' if mins != 1 else ''}"]
    return " ".join(parts)


def send_alerts(alerts, now):
    """Send every alert once to the person responsible.

    Each alert: alert_type, item_id, since, title, message, severity and user_id (None = every active
    Security Administrator, found through the Users service).

    :param alerts: late items found by the service
    :type alerts: list[dict]
    :param now: time of this check (UTC)
    :type now: str
    :return: {"sent": [...], "already_sent": [...], "failed": [...]}, one entry per alert and person
    :rtype: dict
    """
    jobs, failed = [], []
    admins, admins_problem = None, None
    for alert in alerts:
        if alert["user_id"] is not None:
            jobs.append((alert, alert["user_id"]))
            continue
        if admins is None and admins_problem is None:      # ask the Users service once per check
            try:
                admins = [u["user_id"] for u in get_users_by_role(ADMIN)]
                if not admins:
                    admins_problem = "There is no active Security Administrator to alert"
            except UserServiceUnavailable:
                admins_problem = "Users service is unavailable: the administrators to alert cannot be found"
        if admins_problem:
            failed.append(_entry(alert, None, now, reason=admins_problem))
            continue
        jobs += [(alert, user_id) for user_id in admins]

    results = {"sent": [], "already_sent": [], "failed": failed}
    for outcome, entry in run_concurrently(lambda job: _send_once(job[0], job[1], now), jobs):
        results[outcome].append(entry)
    return results


def _send_once(alert, user_id, now):
    """Claim the alert, notify, and release the claim if the notification fails."""
    conn = get_db()
    try:
        rows = conn.execute(
            "INSERT INTO workflow_alerts (alert_type, item_id, user_id, since, title, sent_at) "
            "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (alert_type, item_id, user_id, since) DO NOTHING "
            "RETURNING alert_id",
            (alert["alert_type"], alert["item_id"], user_id, alert["since"], alert["title"], now)).fetchall()
        conn.commit()
    finally:
        conn.close()
    if not rows:
        return "already_sent", _entry(alert, user_id, now)

    alert_id = rows[0]["alert_id"]
    notification_id = notify(user_id, alert["title"], alert["message"], "System Notification", alert["severity"])
    conn = get_db()
    try:
        if notification_id is None:
            conn.execute("DELETE FROM workflow_alerts WHERE alert_id = ?", (alert_id,))
        else:
            conn.execute("UPDATE workflow_alerts SET notification_id = ? WHERE alert_id = ?",
                         (notification_id, alert_id))
        conn.commit()
    finally:
        conn.close()
    if notification_id is None:
        return "failed", _entry(alert, user_id, now, reason="Notification service did not accept the alert; "
                                                             "it will be tried again at the next check")
    return "sent", _entry(alert, user_id, now, alert_id=alert_id, notification_id=notification_id)


def _entry(alert, user_id, now, **extra):
    entry = {"alert_type": alert["alert_type"], "item_id": alert["item_id"], "user_id": user_id,
             "title": alert["title"], "waiting_since": alert["since"],
             "waiting_minutes": waiting_minutes(alert["since"], now)}
    entry.update(extra)
    return entry


def summary(results):
    """'2 alert(s) sent, 1 already sent before, 0 failed' (messages and the audit log)."""
    return (f"{len(results['sent'])} alert(s) sent, {len(results['already_sent'])} already sent before, "
            f"{len(results['failed'])} failed")


def list_alerts(alert_types, limit, offset):
    """Alerts sent so far, newest first.

    :param alert_types: the alert types to include
    :type alert_types: list[str]
    :param limit: page size
    :type limit: int
    :param offset: rows to skip
    :type offset: int
    :return: (alerts, total)
    :rtype: tuple[list[dict], int]
    """
    marks = ", ".join("?" * len(alert_types))
    conn = get_db()
    try:
        rows = conn.execute(f"SELECT * FROM workflow_alerts WHERE alert_type IN ({marks}) "
                            f"ORDER BY alert_id DESC LIMIT ? OFFSET ?", list(alert_types) + [limit, offset]).fetchall()
        total = conn.execute(f"SELECT COUNT(*) FROM workflow_alerts WHERE alert_type IN ({marks})",
                             list(alert_types)).fetchone()[0]
    finally:
        conn.close()
    return [dict(r) for r in rows], total


def start_background_checks(service_name, check):
    """When WORKFLOW_CHECK_EVERY_MINUTES > 0, run check() every that many minutes in a background thread.

    :param service_name: for the log, e.g. "incident_service"
    :type service_name: str
    :param check: function that runs one check (the same one the run endpoint uses)
    :type check: callable
    :return: the thread, or None when the setting is 0 (off)
    :rtype: threading.Thread or None
    """
    if CHECK_EVERY_MINUTES == 0:
        return None

    def loop():
        while True:
            time.sleep(CHECK_EVERY_MINUTES * 60)
            try:
                check()
            except Exception:   # one failed check must not stop the next ones
                log.exception("Automatic workflow check of %s failed", service_name)

    thread = threading.Thread(target=loop, name=f"{service_name}-workflow-check", daemon=True)
    thread.start()
    log.info("Automatic workflow check of %s every %s minute(s)", service_name, CHECK_EVERY_MINUTES)
    return thread

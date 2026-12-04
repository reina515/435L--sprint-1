PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    user_id               INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name             TEXT    NOT NULL,
    username              TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    email_encrypted       TEXT    NOT NULL,
    email_hash            TEXT    NOT NULL UNIQUE,
    password_hash         TEXT    NOT NULL,
    department            TEXT    NOT NULL,
    role                  TEXT    NOT NULL DEFAULT 'Regular Employee'
                          CHECK (role IN ('Security Administrator', 'Security Analyst',
                                          'Regular Employee', 'Auditor')),
    account_status        TEXT    NOT NULL DEFAULT 'Active'
                          CHECK (account_status IN ('Active', 'Inactive', 'Suspended')),
    failed_login_attempts INTEGER NOT NULL DEFAULT 0,
    created_at            TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%S', 'now')),
    updated_at            TEXT,
    last_login            TEXT
);

CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti        TEXT PRIMARY KEY,
    user_id    INTEGER,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assets (
    asset_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_name        TEXT NOT NULL,
    asset_type        TEXT NOT NULL,
    ip_address        TEXT NOT NULL,
    operating_system  TEXT,
    owner_id          INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
    department        TEXT NOT NULL,
    location          TEXT,
    criticality_level TEXT NOT NULL CHECK (criticality_level IN ('Low', 'Medium', 'High', 'Critical')),
    status            TEXT NOT NULL DEFAULT 'Active'
                      CHECK (status IN ('Active', 'Inactive', 'Under Maintenance')),
    created_at        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%S', 'now'))
);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    title               TEXT NOT NULL,
    description         TEXT NOT NULL,
    category            TEXT NOT NULL,
    severity            TEXT NOT NULL CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
    reporter_id         INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
    asset_id            INTEGER REFERENCES assets(asset_id) ON DELETE SET NULL,
    assigned_analyst_id INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
    status              TEXT NOT NULL DEFAULT 'Open'
                        CHECK (status IN ('Open', 'Under Investigation', 'Mitigated', 'Resolved', 'Closed')),
    created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%S', 'now')),
    resolved_at         TEXT,
    -- Sprint 2 (Hayam Itani): last assignment, status change or note (Incomplete Workflow Alerts).
    -- Databases made before Sprint 2 get this column from shared/db.py (ADDED_COLUMNS).
    last_activity_at    TEXT
);

CREATE TABLE IF NOT EXISTS investigation_notes (
    note_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    analyst_id  INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
    content     TEXT NOT NULL,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%S', 'now'))
);

CREATE TABLE IF NOT EXISTS threats (
    threat_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    threat_type  TEXT NOT NULL CHECK (threat_type IN ('IP Address', 'Domain', 'File Hash',
                                                      'Malware Signature', 'Other')),
    threat_value TEXT NOT NULL,
    description  TEXT,
    severity     TEXT NOT NULL CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
    source       TEXT NOT NULL,
    date_added   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%S', 'now')),
    UNIQUE (threat_type, threat_value)
);

-- Sprint 2 (Hayam Itani) - External Threat-Intelligence Feed: the latest converted answer of each
-- outside feed about an indicator. Deleted together with the indicator.
CREATE TABLE IF NOT EXISTS threat_enrichments (
    enrichment_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    threat_id          INTEGER NOT NULL REFERENCES threats(threat_id) ON DELETE CASCADE,
    source             TEXT NOT NULL,
    found              INTEGER NOT NULL CHECK (found IN (0, 1)),
    risk_score         INTEGER CHECK (risk_score IS NULL OR (risk_score >= 0 AND risk_score <= 100)),
    verdict            TEXT,
    suggested_severity TEXT CHECK (suggested_severity IS NULL
                                   OR suggested_severity IN ('Low', 'Medium', 'High', 'Critical')),
    categories         TEXT NOT NULL DEFAULT '[]',
    first_seen         TEXT,
    last_seen          TEXT,
    report_count       INTEGER,
    retrieved_at       TEXT NOT NULL,
    UNIQUE (threat_id, source)
);

CREATE TABLE IF NOT EXISTS logs (
    log_id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id          INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
    original_user_id INTEGER,
    actor_username   TEXT,
    action           TEXT NOT NULL,
    description      TEXT NOT NULL,
    timestamp        TEXT NOT NULL,
    severity         TEXT NOT NULL CHECK (severity IN ('Information', 'Warning', 'Error', 'Critical')),
    related_service  TEXT NOT NULL,
    integrity_hash   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_logs_original_user ON logs(original_user_id);
CREATE INDEX IF NOT EXISTS idx_logs_timestamp     ON logs(timestamp);

CREATE TRIGGER IF NOT EXISTS logs_are_immutable
BEFORE UPDATE ON logs
WHEN NOT (
        NEW.user_id IS NULL AND OLD.user_id IS NOT NULL
    AND NEW.log_id           IS OLD.log_id
    AND NEW.original_user_id IS OLD.original_user_id
    AND NEW.actor_username   IS OLD.actor_username
    AND NEW.action           IS OLD.action
    AND NEW.description      IS OLD.description
    AND NEW.timestamp        IS OLD.timestamp
    AND NEW.severity         IS OLD.severity
    AND NEW.related_service  IS OLD.related_service
    AND NEW.integrity_hash   IS OLD.integrity_hash
)
BEGIN
    SELECT RAISE(ABORT, 'Audit logs are immutable and cannot be modified');
END;

CREATE TABLE IF NOT EXISTS vulnerabilities (
    vulnerability_id  INTEGER PRIMARY KEY AUTOINCREMENT,
    title             TEXT NOT NULL,
    description       TEXT,
    cve_id            TEXT,
    cvss_score        REAL CHECK (cvss_score IS NULL OR (cvss_score >= 0 AND cvss_score <= 10)),
    severity          TEXT NOT NULL CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
    asset_id          INTEGER NOT NULL REFERENCES assets(asset_id) ON DELETE CASCADE,
    discovery_source  TEXT NOT NULL,
    status            TEXT NOT NULL DEFAULT 'Open'
                      CHECK (status IN ('Open', 'Under Investigation', 'In Progress', 'Resolved', 'Closed')),
    created_at        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%S', 'now')),
    resolved_at       TEXT
);

CREATE TABLE IF NOT EXISTS notifications (
    notification_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id           INTEGER NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    title             TEXT NOT NULL,
    message           TEXT NOT NULL,
    notification_type TEXT NOT NULL CHECK (notification_type IN ('Incident Assignment', 'Security Alert',
                                                                  'System Notification', 'Threat Alert',
                                                                  'Vulnerability Alert')),
    severity          TEXT NOT NULL CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
    status            TEXT NOT NULL DEFAULT 'Unread' CHECK (status IN ('Unread', 'Read')),
    created_at        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%S', 'now')),
    read_at           TEXT
);

CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications(user_id);

CREATE TABLE IF NOT EXISTS playbooks (
    playbook_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    name              TEXT NOT NULL,
    description       TEXT,
    incident_category TEXT NOT NULL,
    severity          TEXT NOT NULL CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
    created_by        INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
    created_at        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%S', 'now'))
);

CREATE TABLE IF NOT EXISTS response_actions (
    action_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    playbook_id      INTEGER NOT NULL REFERENCES playbooks(playbook_id) ON DELETE CASCADE,
    description      TEXT NOT NULL,
    step_number      INTEGER NOT NULL CHECK (step_number > 0),
    status           TEXT NOT NULL DEFAULT 'Pending' CHECK (status IN ('Pending', 'In Progress', 'Completed')),
    assigned_user_id INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
    completed_at     TEXT,
    -- Sprint 2 (Hayam Itani): when the step was added (Incomplete Workflow Alerts).
    -- Databases made before Sprint 2 get this column from shared/db.py (ADDED_COLUMNS).
    created_at       TEXT,
    UNIQUE (playbook_id, step_number)
);

-- Sprint 2 (Reina Hani) - indexes for the /logs/search filters (severity, related service, user name)
-- and for "severity over time". The action column is covered by idx_s2_logs_action below.
CREATE INDEX IF NOT EXISTS idx_logs_severity         ON logs(severity);
CREATE INDEX IF NOT EXISTS idx_logs_related_service  ON logs(related_service);
CREATE INDEX IF NOT EXISTS idx_logs_actor_username   ON logs(actor_username COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS idx_logs_sev_time         ON logs(severity, timestamp);

-- Sprint 2 (Reina Hani) - MFA: the secret of each user and if mfa is on (users service)
CREATE TABLE IF NOT EXISTS user_mfa (
    user_id    INTEGER PRIMARY KEY REFERENCES users(user_id) ON DELETE CASCADE,
    secret     TEXT    NOT NULL,
    enabled    INTEGER NOT NULL DEFAULT 0,
    created_at TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%S','now')),
    enabled_at TEXT
);

-- Sprint 2 (Reina Hani) - every try to send a notification with the provider (notification service)
CREATE TABLE IF NOT EXISTS notification_deliveries (
    delivery_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    notification_id INTEGER NOT NULL REFERENCES notifications(notification_id) ON DELETE CASCADE,
    channel         TEXT    NOT NULL,
    destination     TEXT,
    status          TEXT    NOT NULL DEFAULT 'Pending'
                    CHECK (status IN ('Pending', 'Sent', 'Failed')),
    detail          TEXT,
    attempts        INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%S','now')),
    updated_at      TEXT
);
CREATE INDEX IF NOT EXISTS idx_deliveries_notification ON notification_deliveries(notification_id);

-- Sprint 2 (Hayam Itani) - Incomplete Workflow Alerts: one row per alert sent, so an alert is never sent
-- twice. The row is written BEFORE the notification ("claim") and removed again if the notification fails.
-- since = when the waiting started; new activity gives a new "since", so an item stuck again is reported again.
CREATE TABLE IF NOT EXISTS workflow_alerts (
    alert_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_type      TEXT NOT NULL CHECK (alert_type IN ('UNASSIGNED_INCIDENT', 'STALLED_INVESTIGATION',
                                                        'PENDING_RESPONSE_STEP')),
    item_id         INTEGER NOT NULL,          -- incident_id, or action_id for PENDING_RESPONSE_STEP
    user_id         INTEGER NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    since           TEXT NOT NULL,
    title           TEXT NOT NULL,
    notification_id INTEGER,
    sent_at         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%S', 'now')),
    UNIQUE (alert_type, item_id, user_id, since)
);

-- indexes chosen from profiling + EXPLAIN QUERY PLAN
-- (see profiling/explain_plans.py). IF NOT EXISTS keeps init_db() safe on an existing database.
-- assets: search by criticality + department / type, exact ip lookups (the department/name filters are
-- LIKE '%text%' searches, which no b-tree index can serve, so they get no index)
CREATE INDEX IF NOT EXISTS idx_s2_assets_crit_dept   ON assets(criticality_level, department);
CREATE INDEX IF NOT EXISTS idx_s2_assets_type_crit   ON assets(asset_type, criticality_level);
CREATE INDEX IF NOT EXISTS idx_s2_assets_ip          ON assets(ip_address);
-- foreign keys used when an asset is deleted (reference check + ON DELETE CASCADE/SET NULL)
CREATE INDEX IF NOT EXISTS idx_s2_vuln_asset         ON vulnerabilities(asset_id);
CREATE INDEX IF NOT EXISTS idx_s2_incidents_asset    ON incidents(asset_id);
-- vulnerabilities: cve / status lookups and report breakdowns. (severity, status) matters even though a
-- scan with LIMIT looks cheap: the rowid is the last key of every index, so it returns matching rows
-- already ordered by vulnerability_id and the query needs no sort. Measured: without it the planner picks
-- a single-column index and has to sort (per_request.py showed that search 2.4x slower).
CREATE INDEX IF NOT EXISTS idx_s2_vuln_sev_status    ON vulnerabilities(severity, status);
CREATE INDEX IF NOT EXISTS idx_s2_vuln_cve           ON vulnerabilities(cve_id);
CREATE INDEX IF NOT EXISTS idx_s2_vuln_status        ON vulnerabilities(status);
CREATE INDEX IF NOT EXISTS idx_s2_vuln_sev_cvss      ON vulnerabilities(severity, cvss_score DESC);
-- reports: group-by / count queries over other services' tables
CREATE INDEX IF NOT EXISTS idx_s2_incidents_sev_status ON incidents(severity, status);
CREATE INDEX IF NOT EXISTS idx_s2_incidents_status   ON incidents(status);
CREATE INDEX IF NOT EXISTS idx_s2_threats_severity   ON threats(severity);
CREATE INDEX IF NOT EXISTS idx_s2_threats_type       ON threats(threat_type);
CREATE INDEX IF NOT EXISTS idx_s2_threats_date       ON threats(date_added);
CREATE INDEX IF NOT EXISTS idx_s2_logs_action        ON logs(action);

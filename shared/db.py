import os
import sqlite3
import stat

from shared.config import DATABASE_PATH, PROJECT_ROOT

SCHEMA_PATH = os.path.join(PROJECT_ROOT, "database", "schema.sql")

# Sprint 2 (Hayam Itani): columns added to tables that already existed in Sprint 1. CREATE TABLE IF NOT
# EXISTS does not change a table that is already there, so init_db adds these to older databases.
# (table, column, type, UPDATE that fills the column for the rows that already exist, or None)
ADDED_COLUMNS = [
    ("incidents", "last_activity_at", "TEXT",
     "UPDATE incidents SET last_activity_at = MAX(created_at, COALESCE(resolved_at, created_at), "
     "COALESCE((SELECT MAX(n.created_at) FROM investigation_notes n WHERE n.incident_id = incidents.incident_id), "
     "created_at)) WHERE last_activity_at IS NULL"),
    ("response_actions", "created_at", "TEXT",
     "UPDATE response_actions SET created_at = (SELECT p.created_at FROM playbooks p "
     "WHERE p.playbook_id = response_actions.playbook_id) WHERE created_at IS NULL"),
]


# opens a connection to the database with foreign keys turned on
def get_db():
    conn = sqlite3.connect(DATABASE_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 10000")
    return conn


# only the owner can read and write this file
def restrict_file_permissions(path):
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


# creates the tables from schema.sql, it is safe to call it many times
def init_db():
    os.makedirs(os.path.dirname(DATABASE_PATH), exist_ok=True)
    with open(SCHEMA_PATH, "r", encoding="utf-8") as f:
        schema = f.read()
    conn = get_db()
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(schema)
        add_missing_columns(conn)
        conn.commit()
    finally:
        conn.close()
    restrict_file_permissions(DATABASE_PATH)


# adds the ADDED_COLUMNS a database does not have yet and fills them for the rows already there
def add_missing_columns(conn):
    for table, column, column_type, fill in ADDED_COLUMNS:
        existing = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
        if column in existing:
            continue
        try:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {column_type}")
        except sqlite3.OperationalError as exc:
            if "duplicate column" not in str(exc).lower():   # another service added it at the same moment
                raise
        if fill:
            conn.execute(fill)

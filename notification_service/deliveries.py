from shared.db import get_db
from shared.security import utc_now


# saves every try to send a notification and if it worked or not
class DeliveryRepository:
    # saves one delivery try and returns its id
    def record(self, notification_id, channel, destination, status, detail):
        conn = get_db()
        try:
            cur = conn.execute(
                "INSERT INTO notification_deliveries (notification_id, channel, destination, "
                "status, detail, attempts, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 1, ?, ?)",
                (notification_id, channel, destination, status, detail, utc_now(), utc_now()))
            conn.commit()
            return cur.lastrowid
        finally:
            conn.close()

    # finds one delivery by id
    def get(self, delivery_id):
        conn = get_db()
        try:
            row = conn.execute("SELECT * FROM notification_deliveries WHERE delivery_id = ?",
                               (delivery_id,)).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    # all the delivery tries of one notification, newest first
    def list_for(self, notification_id):
        conn = get_db()
        try:
            rows = conn.execute("SELECT * FROM notification_deliveries WHERE notification_id = ? "
                                "ORDER BY delivery_id DESC", (notification_id,)).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

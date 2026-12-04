from functools import lru_cache

from shared.security import crypto


# remembers decrypted messages so the same notification is not decrypted again every time
@lru_cache(maxsize=8192)
def _decrypt_cached(token):
    return crypto.decrypt(token)


class Notification:
    # builds a Notification from a row and decrypts the message
    def __init__(self, row):
        self.notification_id = row["notification_id"]
        self.user_id = row["user_id"]
        self.title = row["title"]
        self.message = _decrypt_cached(row["message"])
        self.notification_type = row["notification_type"]
        self.severity = row["severity"]
        self.status = row["status"]
        self.created_at = row["created_at"]
        self.read_at = row["read_at"]

    # true if the notification was already read
    @property
    def is_read(self):
        return self.status == "Read"

    # the notification as a dictionary for the api
    def to_dict(self):
        return {
            "notification_id": self.notification_id,
            "user_id": self.user_id,
            "title": self.title,
            "message": self.message,
            "notification_type": self.notification_type,
            "severity": self.severity,
            "status": self.status,
            "created_at": self.created_at,
            "read_at": self.read_at,
        }

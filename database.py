
import sqlite3
from datetime import datetime, timezone
import os

DATABASE = "logs/waf.db"


def initialise_database():
    os.makedirs("logs", exist_ok=True)

    connection = sqlite3.connect(DATABASE)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS request_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            method TEXT,
            path TEXT,
            status TEXT,
            attack_type TEXT,
            matched_rule TEXT,
            http_status INTEGER
        )
    """)

    connection.commit()
    connection.close()


def save_log(method, path, status, attack_type, matched_rule, http_status):
    connection = sqlite3.connect(DATABASE)

    timestamp = datetime.now(timezone.utc).isoformat()

    connection.execute("""
        INSERT INTO request_logs
        (timestamp, method, path, status, attack_type, matched_rule, http_status)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        timestamp,
        method,
        path,
        status,
        attack_type,
        matched_rule,
        http_status
    ))

    connection.commit()
    connection.close()

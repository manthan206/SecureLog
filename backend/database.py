
import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"

DATA_DIR.mkdir(exist_ok=True)

DB_PATH = DATA_DIR / "securelog.db"


def get_connection():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS log_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_ip TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                method TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                protocol TEXT NOT NULL,
                status_code INTEGER NOT NULL,
                response_size INTEGER NOT NULL
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_log_ip
            ON log_events(source_ip)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_log_timestamp
            ON log_events(timestamp)
        """)

        connection.commit()


def save_events(events):
    with get_connection() as connection:
        connection.executemany("""
            INSERT INTO log_events (
                source_ip,
                timestamp,
                method,
                endpoint,
                protocol,
                status_code,
                response_size
            )
            VALUES (
                :source_ip,
                :timestamp,
                :method,
                :endpoint,
                :protocol,
                :status_code,
                :response_size
            )
        """, events)

        connection.commit()


def get_all_events(limit=500):
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT * FROM log_events
            ORDER BY timestamp DESC
            LIMIT ?
        """, (limit,)).fetchall()

        return [dict(row) for row in rows]
def initialize_alert_table():
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS security_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_ip TEXT NOT NULL,
                threat_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                description TEXT NOT NULL,
                evidence TEXT NOT NULL,
                detected_at TEXT NOT NULL
            )
        """)
        connection.commit()


def clear_alerts():
    with get_connection() as connection:
        connection.execute("DELETE FROM security_alerts")
        connection.commit()


def save_alerts(alerts):
    with get_connection() as connection:
        connection.executemany("""
            INSERT INTO security_alerts (
                source_ip,
                threat_type,
                severity,
                description,
                evidence,
                detected_at
            )
            VALUES (
                :source_ip,
                :threat_type,
                :severity,
                :description,
                :evidence,
                :detected_at
            )
        """, alerts)
        connection.commit()


def get_all_alerts():
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT * FROM security_alerts
            ORDER BY detected_at DESC
        """).fetchall()

        return [dict(row) for row in rows]


def initialize_ml_table():
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS ml_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_ip TEXT NOT NULL,
                anomaly_score REAL NOT NULL,
                features TEXT NOT NULL,
                description TEXT NOT NULL,
                detected_at TEXT NOT NULL
            )
        """)
        connection.commit()


def clear_ml_alerts():
    with get_connection() as connection:
        connection.execute("DELETE FROM ml_alerts")
        connection.commit()


def save_ml_alerts(alerts):
    with get_connection() as connection:
        connection.executemany("""
            INSERT INTO ml_alerts (
                source_ip,
                anomaly_score,
                features,
                description,
                detected_at
            )
            VALUES (
                :source_ip,
                :anomaly_score,
                :features,
                :description,
                :detected_at
            )
        """, alerts)
        connection.commit()


def get_ml_alerts():
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT * FROM ml_alerts
            ORDER BY detected_at DESC
        """).fetchall()

        return [dict(row) for row in rows]

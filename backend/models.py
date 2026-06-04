import sqlite3
import os
from datetime import datetime
from config import DATABASE_PATH


def get_db():
    db_dir = os.path.dirname(DATABASE_PATH)
    if db_dir and not os.path.exists(db_dir):
        os.makedirs(db_dir, exist_ok=True)
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init_db():
    conn = get_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            type TEXT NOT NULL,
            severity TEXT NOT NULL DEFAULT 'medium',
            source_ip TEXT,
            dest_ip TEXT,
            dest_port INTEGER,
            description TEXT,
            timestamp TEXT NOT NULL,
            is_read INTEGER DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS traffic_stats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            total_packets INTEGER DEFAULT 0,
            total_bytes INTEGER DEFAULT 0,
            packet_rate REAL DEFAULT 0,
            byte_rate REAL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS blacklist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT NOT NULL UNIQUE,
            description TEXT DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp DESC);
        CREATE INDEX IF NOT EXISTS idx_traffic_timestamp ON traffic_stats(timestamp DESC);
    """)
    conn.commit()
    conn.close()


class AlertManager:
    @staticmethod
    def add_alert(alert_type, severity, source_ip, description, dest_ip=None, dest_port=None):
        conn = get_db()
        now = datetime.now().isoformat()
        conn.execute(
            "INSERT INTO alerts (type, severity, source_ip, dest_ip, dest_port, description, timestamp) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (alert_type, severity, source_ip, dest_ip, dest_port, description, now),
        )
        conn.commit()
        alert_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        conn.close()
        return {
            "id": alert_id,
            "type": alert_type,
            "severity": severity,
            "source_ip": source_ip,
            "dest_ip": dest_ip,
            "dest_port": dest_port,
            "description": description,
            "timestamp": now,
            "is_read": 0,
        }

    @staticmethod
    def get_recent_alerts(limit=100):
        conn = get_db()
        rows = conn.execute(
            "SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?", (limit,)
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    @staticmethod
    def mark_read(alert_id):
        conn = get_db()
        conn.execute("UPDATE alerts SET is_read=1 WHERE id=?", (alert_id,))
        conn.commit()
        conn.close()

    @staticmethod
    def clear_all():
        conn = get_db()
        conn.execute("DELETE FROM alerts")
        conn.commit()
        conn.close()

    @staticmethod
    def get_alert_count():
        conn = get_db()
        count = conn.execute("SELECT COUNT(*) FROM alerts WHERE is_read=0").fetchone()[0]
        conn.close()
        return count

    @staticmethod
    def search_alerts(alert_type=None, severity=None, search=None, page=1, per_page=50):
        conn = get_db()
        query = "SELECT * FROM alerts WHERE 1=1"
        params = []
        if alert_type:
            query += " AND type=?"
            params.append(alert_type)
        if severity:
            query += " AND severity=?"
            params.append(severity)
        if search:
            query += " AND (source_ip LIKE ? OR dest_ip LIKE ? OR description LIKE ?)"
            s = f"%{search}%"
            params.extend([s, s, s])
        query += " ORDER BY timestamp DESC"
        total = conn.execute(
            f"SELECT COUNT(*) FROM ({query.replace('SELECT *', 'SELECT 1')})", params
        ).fetchone()[0]
        offset = (page - 1) * per_page
        rows = conn.execute(
            f"{query} LIMIT ? OFFSET ?", params + [per_page, offset]
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows], total

    @staticmethod
    def get_distinct_types():
        conn = get_db()
        rows = conn.execute("SELECT DISTINCT type FROM alerts ORDER BY type").fetchall()
        conn.close()
        return [r["type"] for r in rows]

    @staticmethod
    def get_alert_timeline(minutes=30):
        conn = get_db()
        from datetime import timedelta
        cutoff = (datetime.now() - timedelta(minutes=minutes)).isoformat()
        rows = conn.execute(
            """
            SELECT substr(timestamp, 1, 16) AS minute,
                   COUNT(*) AS count,
                   severity
            FROM alerts
            WHERE timestamp >= ?
            GROUP BY minute, severity
            ORDER BY minute
            """,
            (cutoff,),
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]


class BlacklistManager:
    @staticmethod
    def get_all():
        conn = get_db()
        rows = conn.execute("SELECT * FROM blacklist ORDER BY created_at DESC").fetchall()
        conn.close()
        return [dict(r) for r in rows]

    @staticmethod
    def add(ip_address, description=""):
        conn = get_db()
        now = datetime.now().isoformat()
        try:
            conn.execute(
                "INSERT INTO blacklist (ip_address, description, created_at) VALUES (?, ?, ?)",
                (ip_address, description, now),
            )
            conn.commit()
            return True
        except sqlite3.IntegrityError:
            return False
        finally:
            conn.close()

    @staticmethod
    def remove(ip_id):
        conn = get_db()
        conn.execute("DELETE FROM blacklist WHERE id=?", (ip_id,))
        conn.commit()
        conn.close()

    @staticmethod
    def is_blacklisted(ip_address):
        conn = get_db()
        row = conn.execute(
            "SELECT 1 FROM blacklist WHERE ip_address=?", (ip_address,)
        ).fetchone()
        conn.close()
        return row is not None


class TrafficStatsManager:
    @staticmethod
    def add_record(timestamp, total_packets, total_bytes, packet_rate, byte_rate):
        conn = get_db()
        conn.execute(
            "INSERT INTO traffic_stats (timestamp, total_packets, total_bytes, packet_rate, byte_rate) "
            "VALUES (?, ?, ?, ?, ?)",
            (timestamp, total_packets, total_bytes, packet_rate, byte_rate),
        )
        conn.commit()
        conn.close()

    @staticmethod
    def get_recent(limit=60):
        conn = get_db()
        rows = conn.execute(
            "SELECT * FROM traffic_stats ORDER BY timestamp DESC LIMIT ?", (limit,)
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows][::-1]

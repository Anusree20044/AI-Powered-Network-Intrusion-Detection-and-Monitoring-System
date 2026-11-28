import sqlite3
import os
import time
from typing import List, Dict, Any

DB_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "database")
os.makedirs(DB_DIR, exist_ok=True)
DB_NAME = os.path.join(DB_DIR, "intrusion_system.db")

def get_db_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_connection()
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS known_devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            mac TEXT UNIQUE NOT NULL,
            ip TEXT,
            hostname TEXT,
            vendor TEXT,
            status TEXT DEFAULT 'trusted',
            first_seen REAL NOT NULL,
            last_seen REAL NOT NULL
        )
    ''')
    
    c.execute('''
        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            start_time REAL NOT NULL
        )
    ''')
    
    c.execute('''
        CREATE TABLE IF NOT EXISTS system_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id INTEGER NOT NULL,
            timestamp REAL NOT NULL,
            level TEXT NOT NULL,
            message TEXT NOT NULL,
            FOREIGN KEY(session_id) REFERENCES sessions(id)
        )
    ''')
    
    c.execute('''
        CREATE TABLE IF NOT EXISTS intrusion_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_mac TEXT NOT NULL,
            device_ip TEXT,
            device_hostname TEXT,
            event_type TEXT NOT NULL,
            message TEXT,
            timestamp REAL NOT NULL,
            resolved INTEGER DEFAULT 0
        )
    ''')
    
    c.execute('''
        CREATE TABLE IF NOT EXISTS device_aliases (
            mac TEXT PRIMARY KEY,
            custom_name TEXT NOT NULL,
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL
        )
    ''')
    
    conn.commit()
    conn.close()

class Database:
    @staticmethod
    def save_device(device: Dict[str, Any]):
        """Save or update a known device"""
        conn = get_db_connection()
        c = conn.cursor()
        
        c.execute('''
            INSERT OR REPLACE INTO known_devices (mac, ip, hostname, vendor, status, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (
            device.get('mac'),
            device.get('ip'),
            device.get('hostname'),
            device.get('vendor'),
            device.get('status', 'trusted'),
            device.get('first_seen', time.time()),
            device.get('last_seen', time.time())
        ))
        conn.commit()
        conn.close()
    
    @staticmethod
    def get_known_devices() -> List[Dict[str, Any]]:
        """Get all known devices"""
        conn = get_db_connection()
        c = conn.cursor()
        c.execute('SELECT * FROM known_devices ORDER BY last_seen DESC')
        rows = c.fetchall()
        conn.close()
        
        devices = []
        for row in rows:
            devices.append({
                "id": row["id"],
                "mac": row["mac"],
                "ip": row["ip"],
                "hostname": row["hostname"],
                "vendor": row["vendor"],
                "status": row["status"],
                "first_seen": row["first_seen"],
                "last_seen": row["last_seen"]
            })
        return devices
    
    @staticmethod
    def save_intrusion(intrusion: Dict[str, Any]):
        """Save an intrusion event"""
        conn = get_db_connection()
        c = conn.cursor()
        
        device = intrusion.get('device', {})
        c.execute('''
            INSERT INTO intrusion_events (device_mac, device_ip, device_hostname, event_type, message, timestamp)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (
            device.get('mac'),
            device.get('ip'),
            device.get('hostname'),
            intrusion.get('type', 'UNKNOWN'),
            intrusion.get('message'),
            intrusion.get('timestamp', time.time())
        ))
        conn.commit()
        conn.close()
    
    @staticmethod
    def get_intrusions() -> List[Dict[str, Any]]:
        """Get all intrusion events"""
        conn = get_db_connection()
        c = conn.cursor()
        c.execute('SELECT * FROM intrusion_events ORDER BY timestamp DESC')
        rows = c.fetchall()
        conn.close()
        
        intrusions = []
        for row in rows:
            intrusions.append({
                "id": row["id"],
                "device_mac": row["device_mac"],
                "device_ip": row["device_ip"],
                "device_hostname": row["device_hostname"],
                "event_type": row["event_type"],
                "message": row["message"],
                "timestamp": row["timestamp"],
                "resolved": row["resolved"]
            })
        return intrusions
    
    @staticmethod
    def set_device_alias(mac: str, custom_name: str):
        """Set or update a custom name for a device"""
        conn = get_db_connection()
        c = conn.cursor()
        
        current_time = time.time()
        c.execute('''
            INSERT INTO device_aliases (mac, custom_name, created_at, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(mac) DO UPDATE SET
                custom_name = excluded.custom_name,
                updated_at = excluded.updated_at
        ''', (mac.upper(), custom_name, current_time, current_time))
        
        conn.commit()
        conn.close()
    
    @staticmethod
    def get_device_alias(mac: str) -> str:
        """Get custom name for a device, returns None if not set"""
        conn = get_db_connection()
        c = conn.cursor()
        
        c.execute('SELECT custom_name FROM device_aliases WHERE mac = ?', (mac.upper(),))
        row = c.fetchone()
        conn.close()
        
        return row["custom_name"] if row else None
    
    @staticmethod
    def get_all_aliases() -> Dict[str, str]:
        """Get all device aliases as a dict {mac: custom_name}"""
        conn = get_db_connection()
        c = conn.cursor()
        
        c.execute('SELECT mac, custom_name FROM device_aliases')
        rows = c.fetchall()
        conn.close()
        
        return {row["mac"]: row["custom_name"] for row in rows}
    
    @staticmethod
    def delete_device_alias(mac: str):
        """Remove custom name for a device"""
        conn = get_db_connection()
        c = conn.cursor()
        
        c.execute('DELETE FROM device_aliases WHERE mac = ?', (mac.upper(),))
        conn.commit()
        conn.close()

    @staticmethod
    def create_session() -> int:
        """Create a new logging session on server startup"""
        conn = get_db_connection()
        c = conn.cursor()
        c.execute('INSERT INTO sessions (start_time) VALUES (?)', (time.time(),))
        session_id = c.lastrowid
        conn.commit()
        conn.close()
        return session_id or 0
        
    @staticmethod
    def add_system_log(session_id: int, level: str, message: str, timestamp: float = 0.0):
        """Add a log entry for a specific session"""
        if timestamp == 0.0:
            timestamp = time.time()
        conn = get_db_connection()
        c = conn.cursor()
        c.execute('''
            INSERT INTO system_logs (session_id, timestamp, level, message)
            VALUES (?, ?, ?, ?)
        ''', (session_id, timestamp, level, message))
        conn.commit()
        conn.close()
        
    @staticmethod
    def get_session_logs(session_id: int) -> List[Dict[str, Any]]:
        """Get all logs for a specific session"""
        conn = get_db_connection()
        c = conn.cursor()
        c.execute('SELECT * FROM system_logs WHERE session_id = ? ORDER BY timestamp ASC', (session_id,))
        rows = c.fetchall()
        conn.close()
        
        logs = []
        for row in rows:
            # Format timestamp exactly as old file logic
            time_str = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(row["timestamp"]))
            logs.append({
                "timestamp": time_str,
                "level": row["level"],
                "message": row["message"]
            })
        return logs

    @staticmethod
    def get_all_sessions() -> List[Dict[str, Any]]:
        """Get all sessions sorted from newest to oldest"""
        conn = get_db_connection()
        c = conn.cursor()
        c.execute('SELECT * FROM sessions ORDER BY id DESC')
        rows = c.fetchall()
        conn.close()
        
        sessions = []
        for row in rows:
            time_str = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(row["start_time"]))
            sessions.append({
                "id": row["id"],
                "start_time": time_str
            })
        return sessions


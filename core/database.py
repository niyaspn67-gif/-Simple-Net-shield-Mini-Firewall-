import sqlite3
import os
import json
from datetime import datetime
from config import DATABASE_PATH, DEFAULT_WHITELIST

def get_db_connection():
    """Create a database connection with dict-like row access."""
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def init_database():
    """Initialize the SQLite database with full schema and default data."""
    conn = get_db_connection()
    cursor = conn.cursor()

    # Table 1: System Settings & State
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS system_settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Table 2: Blocked IPs
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS blocked_ips (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT UNIQUE NOT NULL,
            direction TEXT NOT NULL DEFAULT 'inbound', -- inbound, outbound, both
            protocol TEXT NOT NULL DEFAULT 'ANY',       -- TCP, UDP, ANY
            port TEXT DEFAULT 'ANY',
            threat_level TEXT NOT NULL DEFAULT 'High',  -- Low, Medium, High, Critical
            threat_type TEXT NOT NULL DEFAULT 'Manual Block', -- Port Scan, Brute Force, Malware, DDoS, Manual Block
            reason TEXT,
            mode TEXT NOT NULL DEFAULT 'simulation',    -- simulation or real
            rule_name TEXT,                             -- Windows Firewall Rule name if real
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            expires_at TIMESTAMP NULL,                  -- NULL for permanent
            is_active INTEGER DEFAULT 1,
            block_count INTEGER DEFAULT 0               -- Simulated packet drop count
        )
    """)

    # Table 3: Active Firewall Rules (Both real and simulated)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS firewall_rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            rule_name TEXT UNIQUE NOT NULL,
            display_name TEXT NOT NULL,
            direction TEXT NOT NULL,                    -- Inbound, Outbound
            action TEXT NOT NULL DEFAULT 'Block',       -- Block, Allow
            remote_ip TEXT NOT NULL,
            protocol TEXT DEFAULT 'ANY',
            local_port TEXT DEFAULT 'ANY',
            remote_port TEXT DEFAULT 'ANY',
            mode TEXT NOT NULL,                         -- simulation or real
            is_enabled INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Table 4: Security Audit Logs
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            action TEXT NOT NULL,                       -- BLOCK_IP, UNBLOCK_IP, MODE_CHANGE, THREAT_DETECTED, RULE_SYNC, PACKET_DROP
            severity TEXT NOT NULL DEFAULT 'INFO',      -- INFO, WARNING, ALERT, CRITICAL
            source_ip TEXT,
            destination_ip TEXT,
            port TEXT,
            protocol TEXT,
            details TEXT,
            mode TEXT NOT NULL DEFAULT 'simulation'
        )
    """)

    # Table 5: Protected Whitelist
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS ip_whitelist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT UNIQUE NOT NULL,
            description TEXT,
            category TEXT DEFAULT 'custom',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Table 6: Simulated Network Traffic Stream
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS traffic_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            source_ip TEXT NOT NULL,
            destination_ip TEXT NOT NULL,
            port INTEGER NOT NULL,
            protocol TEXT NOT NULL,
            status TEXT NOT NULL,                       -- ALLOWED, BLOCKED, DROPPED
            threat_score INTEGER DEFAULT 0,
            simulated_location TEXT DEFAULT 'Unknown'
        )
    """)

    # Populate Default Settings if empty
    cursor.execute("SELECT COUNT(*) FROM system_settings")
    if cursor.fetchone()[0] == 0:
        cursor.executemany("""
            INSERT INTO system_settings (key, value) VALUES (?, ?)
        """, [
            ("operation_mode", "simulation"),
            ("auto_defense", "enabled"),
            ("simulation_traffic_rate", "normal"),
            ("notification_sound", "enabled"),
            ("last_rule_sync", datetime.now().isoformat())
        ])

    # Populate Default Whitelist if empty
    cursor.execute("SELECT COUNT(*) FROM ip_whitelist")
    if cursor.fetchone()[0] == 0:
        for item in DEFAULT_WHITELIST:
            cursor.execute("""
                INSERT OR IGNORE INTO ip_whitelist (ip_address, description, category)
                VALUES (?, ?, ?)
            """, (item["ip"], item["description"], item["category"]))

    # Populate sample blocked IPs for immediate demonstration if empty
    cursor.execute("SELECT COUNT(*) FROM blocked_ips")
    if cursor.fetchone()[0] == 0:
        sample_blocks = [
            ("185.220.101.5", "inbound", "TCP", "ANY", "Critical", "Tor Exit Node / Brute Force", "Repetitive RDP brute force attempts detected on port 3389", "simulation", "NETSHIELD_BLOCK_185_220_101_5", 342),
            ("45.154.255.89", "inbound", "TCP", "445", "High", "SMB Exploitation", "Attempted EternalBlue scanning and reconnaissance probe", "simulation", "NETSHIELD_BLOCK_45_154_255_89", 119),
            ("198.51.100.42", "both", "ANY", "ANY", "Medium", "Suspicious Port Scan", "Sequential SYN scan across ports 1-1024", "simulation", "NETSHIELD_BLOCK_198_51_100_42", 58),
            ("103.203.57.18", "inbound", "UDP", "53", "Critical", "DNS Amplification DDoS", "High-volume reflected spoofed UDP traffic targeting local gateway", "simulation", "NETSHIELD_BLOCK_103_203_57_18", 894),
        ]
        for ip, direction, protocol, port, threat_level, threat_type, reason, mode, rule_name, count in sample_blocks:
            cursor.execute("""
                INSERT OR IGNORE INTO blocked_ips 
                (ip_address, direction, protocol, port, threat_level, threat_type, reason, mode, rule_name, block_count)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (ip, direction, protocol, port, threat_level, threat_type, reason, mode, rule_name, count))

            cursor.execute("""
                INSERT OR IGNORE INTO firewall_rules
                (rule_name, display_name, direction, action, remote_ip, protocol, local_port, remote_port, mode, is_enabled)
                VALUES (?, ?, ?, 'Block', ?, ?, ?, 'ANY', ?, 1)
            """, (rule_name, f"NetShield Block: {ip}", direction.capitalize(), ip, protocol, port, mode))

        # Initial security logs
        initial_logs = [
            ("SYSTEM_INIT", "INFO", "127.0.0.1", "127.0.0.1", "5000", "TCP", "NETSHIELD cybersecurity engine initialized in SIMULATION mode.", "simulation"),
            ("BLOCK_IP", "CRITICAL", "185.220.101.5", "192.168.1.105", "3389", "TCP", "Automated block applied: Repetitive RDP brute force attempts.", "simulation"),
            ("BLOCK_IP", "ALERT", "45.154.255.89", "192.168.1.105", "445", "TCP", "Automated block applied: SMB Reconnaissance probe detected.", "simulation"),
            ("BLOCK_IP", "WARNING", "198.51.100.42", "192.168.1.105", "ANY", "TCP", "Automated block applied: SYN port scan signature detected.", "simulation"),
            ("BLOCK_IP", "CRITICAL", "103.203.57.18", "192.168.1.105", "53", "UDP", "Automated block applied: DNS Amplification volumetric flood.", "simulation")
        ]
        for action, severity, src, dst, port, proto, details, mode in initial_logs:
            cursor.execute("""
                INSERT INTO security_logs (action, severity, source_ip, destination_ip, port, protocol, details, mode)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (action, severity, src, dst, port, proto, details, mode))

    conn.commit()
    conn.close()

if __name__ == "__main__":
    init_database()
    print("Database initialized successfully at:", DATABASE_PATH)

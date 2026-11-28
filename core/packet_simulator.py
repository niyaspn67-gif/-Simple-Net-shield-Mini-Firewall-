import random
import time
import threading
from datetime import datetime
from config import RULE_PREFIX_SIM
from core.database import get_db_connection
from core.logger import log_security_event

# Pool of realistic external IPs for network traffic simulation
SUSPICIOUS_IP_POOL = [
    ("185.220.101.5", "Tor Exit Node", "Russia"),
    ("45.154.255.89", "Known C2 Scanner", "Netherlands"),
    ("198.51.100.42", "Port Scanner", "Germany"),
    ("103.203.57.18", "DDoS Reflector", "China"),
    ("194.26.29.112", "Brute Force Bot", "Seychelles"),
    ("91.240.118.172", "Vulnerability Probe", "Ukraine"),
    ("82.102.23.4", "Malicious Relay", "United Kingdom"),
    ("176.119.25.18", "Web Reconnaissance", "Brazil"),
    ("203.0.113.195", "Credential Stuffer", "United States"),
    ("141.98.11.88", "RDP Brute Forcer", "Bulgaria")
]

NORMAL_IP_POOL = [
    ("142.250.190.46", "Google Services", "United States"),
    ("104.244.42.1", "CDN Edge", "United States"),
    ("151.101.65.140", "Fastly CDN", "United States"),
    ("13.107.4.52", "Microsoft Azure", "United States"),
    ("17.253.144.10", "Apple Services", "United States")
]

class PacketSimulator:
    """
    Simulated Network Traffic Generator and Attack Detector.
    Tests NetShield's packet inspection and automated defense responses.
    
    SECURITY GUARANTEE:
    Autonomous threat blocking is strictly restricted to SIMULATION sandbox mode.
    Under NO circumstance does the simulator ever call real netsh or modify
    real Windows Defender Firewall rules.
    """
    def __init__(self):
        self._running = False
        self._thread = None

    def start(self):
        if not self._running:
            self._running = True
            self._thread = threading.Thread(target=self._run_loop, daemon=True)
            self._thread.start()

    def stop(self):
        self._running = False

    def is_running(self):
        return self._running

    def generate_single_packet(self):
        """Generate one simulated network packet event and test against rules."""
        is_suspicious = random.random() < 0.45
        if is_suspicious:
            ip, threat_tag, location = random.choice(SUSPICIOUS_IP_POOL)
            threat_score = random.randint(55, 98)
            port, proto = random.choice([(3389, "TCP"), (445, "TCP"), (22, "TCP"), (53, "UDP"), (80, "TCP")])
        else:
            ip, threat_tag, location = random.choice(NORMAL_IP_POOL)
            threat_score = random.randint(2, 25)
            port, proto = random.choice([(443, "TCP"), (80, "TCP"), (53, "UDP")])

        conn = get_db_connection()
        cursor = conn.cursor()

        # Check if source IP is blocked in database
        cursor.execute("SELECT id, block_count, threat_level, reason, mode FROM blocked_ips WHERE ip_address = ? AND is_active = 1", (ip,))
        blocked_rule = cursor.fetchone()

        status = "ALLOWED"
        if blocked_rule:
            status = "BLOCKED"
            new_count = blocked_rule["block_count"] + 1
            cursor.execute("UPDATE blocked_ips SET block_count = ? WHERE id = ?", (new_count, blocked_rule["id"]))
            
            # Log packet drop periodically
            if new_count % 5 == 1:
                cursor.execute("""
                    INSERT INTO security_logs (action, severity, source_ip, destination_ip, port, protocol, details, mode)
                    VALUES ('PACKET_DROP', 'ALERT', ?, '192.168.1.100', ?, ?, ?, 'simulation')
                """, (ip, str(port), proto, f"Simulated intrusion attempt intercepted. Threat tag: {threat_tag} (Rule Mode: {blocked_rule['mode'].upper()})"))

        # Check auto-defense setting
        cursor.execute("SELECT value FROM system_settings WHERE key = 'auto_defense'")
        auto_def = cursor.fetchone()
        auto_defense_enabled = auto_def and auto_def["value"] == "enabled"

        # Check if IP is in whitelist
        cursor.execute("SELECT ip_address FROM ip_whitelist WHERE ip_address = ?", (ip,))
        whitelisted = cursor.fetchone()

        # Autonomous defense: STRICTLY SIMULATION ONLY
        auto_blocked = False
        if not blocked_rule and not whitelisted and auto_defense_enabled and threat_score >= 88:
            status = "AUTO_BLOCKED"
            sim_rule_name = f"{RULE_PREFIX_SIM}AUTO_{ip.replace('.', '_')}"
            cursor.execute("""
                INSERT OR IGNORE INTO blocked_ips 
                (ip_address, direction, protocol, port, threat_level, threat_type, reason, mode, rule_name, is_active, block_count)
                VALUES (?, 'inbound', ?, ?, 'Critical', ?, ?, 'simulation', ?, 1, 1)
            """, (ip, proto, str(port), threat_tag, f"Autonomous simulation containment (Threat Score: {threat_score})", sim_rule_name))
            
            cursor.execute("""
                INSERT INTO security_logs (action, severity, source_ip, destination_ip, port, protocol, details, mode)
                VALUES ('THREAT_DETECTED', 'CRITICAL', ?, '192.168.1.100', ?, ?, ?, 'simulation')
            """, (ip, str(port), proto, f"Autonomous defense trigger: {threat_tag} (Threat Score: {threat_score}). Applied in SIMULATION sandbox only."))
            auto_blocked = True

        # Store in traffic history (limit to last 150 records)
        cursor.execute("""
            INSERT INTO traffic_history (source_ip, destination_ip, port, protocol, status, threat_score, simulated_location)
            VALUES (?, '192.168.1.100', ?, ?, ?, ?, ?)
        """, (ip, port, proto, status, threat_score, location))

        # Cleanup old traffic records
        cursor.execute("DELETE FROM traffic_history WHERE id NOT IN (SELECT id FROM traffic_history ORDER BY id DESC LIMIT 150)")

        conn.commit()
        conn.close()

        return {
            "source_ip": ip,
            "destination_ip": "192.168.1.100",
            "port": port,
            "protocol": proto,
            "status": status,
            "threat_score": threat_score,
            "location": location,
            "timestamp": datetime.now().strftime("%H:%M:%S"),
            "auto_blocked": auto_blocked
        }

    def _run_loop(self):
        while self._running:
            try:
                self.generate_single_packet()
            except Exception as e:
                print(f"[SIMULATOR ERROR] {e}")
            time.sleep(random.uniform(2.0, 4.0))

packet_simulator = PacketSimulator()

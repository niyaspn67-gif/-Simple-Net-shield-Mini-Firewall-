import sys
import os
import unittest
import json
import sqlite3
import ipaddress

# Ensure d:\project is on sys.path
sys.path.insert(0, r"d:\project")

from config import (
    APP_NAME, APP_VERSION, SERVER_HOST, SERVER_PORT,
    RULE_PREFIX_REAL, RULE_PREFIX_SIM, FIREWALL_RULE_PREFIX,
    DEFAULT_WHITELIST
)
from core.database import init_database, get_db_connection
from core.firewall_manager import FirewallManager
from core.real_firewall import (
    sanitize_port, sanitize_protocol, delete_real_firewall_rule,
    add_real_firewall_rule, is_admin
)
from core.sim_firewall import sim_firewall
from core.packet_simulator import packet_simulator
from app import create_app

class NetShieldSecurityTestSuite(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        init_database()
        cls.app = create_app()
        cls.client = cls.app.test_client()

    def setUp(self):
        # Always set to simulation mode before each test
        conn = get_db_connection()
        conn.execute("UPDATE system_settings SET value = 'simulation' WHERE key = 'operation_mode'")
        conn.commit()
        conn.close()

    # -------------------------------------------------------------------------
    # TEST 1: Database Initialization and Persistence
    # -------------------------------------------------------------------------
    def test_01_database_tables_exist(self):
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = {row[0] for row in cursor.fetchall()}
        conn.close()

        required_tables = {
            "system_settings", "blocked_ips", "firewall_rules",
            "security_logs", "ip_whitelist", "traffic_history"
        }
        for t in required_tables:
            self.assertIn(t, tables, f"Missing required database table: {t}")

    # -------------------------------------------------------------------------
    # TEST 2: IP Address Validation (IPv4, IPv6, CIDR, Injections)
    # -------------------------------------------------------------------------
    def test_02_ip_validation_valid_formats(self):
        valid_ips = [
            "192.168.1.1",
            "10.0.0.0/24",
            "172.16.50.4",
            "2001:db8::1",
            "fe80::1",
            "2001:db8::/32",
            "198.51.100.254"
        ]
        for ip in valid_ips:
            ok, res = FirewallManager.validate_ip(ip)
            self.assertTrue(ok, f"Expected valid IP for '{ip}', got error: {res}")

    def test_03_ip_validation_rejects_injections_and_invalid(self):
        invalid_ips = [
            "",
            "   ",
            "not_an_ip",
            "999.999.999.999",
            "192.168.1.1; netsh advfirewall set allprofiles state off",
            "192.168.1.1 | calc.exe",
            "192.168.1.1 & dir",
            "192.168.1.1\nreboot",
            "192.168.1.300",
            "2001:xyz::1"
        ]
        for inv in invalid_ips:
            ok, res = FirewallManager.validate_ip(inv)
            self.assertFalse(ok, f"Expected invalid IP for '{inv}', but was accepted: {res}")

    # -------------------------------------------------------------------------
    # TEST 3: Command Injection Defense in Port and Protocol
    # -------------------------------------------------------------------------
    def test_04_sanitize_port_and_protocol(self):
        # Valid ports
        for p in ["ANY", "80", "443", "3389", "80-90", "80,443,8080"]:
            ok, val = sanitize_port(p)
            self.assertTrue(ok, f"Port '{p}' should be valid, got {val}")

        # Malicious / invalid ports
        for p in ["80; netsh", "80 | dir", "80 action=allow", "80\n", "abc", "80 443"]:
            ok, val = sanitize_port(p)
            self.assertFalse(ok, f"Port '{p}' should be rejected, but was accepted")

        # Valid protocols
        for pr in ["TCP", "UDP", "ICMPv4", "ICMPv6", "ANY"]:
            ok, val = sanitize_protocol(pr)
            self.assertTrue(ok, f"Protocol '{pr}' should be valid")

        # Malicious / invalid protocols
        for pr in ["TCP; dir", "IP", "RAW", "HTTP", "TCP action=allow"]:
            ok, val = sanitize_protocol(pr)
            self.assertFalse(ok, f"Protocol '{pr}' should be rejected")

    # -------------------------------------------------------------------------
    # TEST 4: NetShield-Only Firewall Rule Deletion (Prevent Arbitrary Deletion)
    # -------------------------------------------------------------------------
    def test_05_prevent_arbitrary_firewall_rule_deletion(self):
        dangerous_rule_names = [
            "all",
            "Core Networking - DNS (UDP-Out)",
            "Windows Defender Firewall Remote Management",
            "Allow Web Traffic",
            "MY_CUSTOM_RULE",
            "ANY_RULE_NAME"
        ]
        for name in dangerous_rule_names:
            ok, msg = delete_real_firewall_rule(name)
            self.assertFalse(ok, f"delete_real_firewall_rule should reject non-NetShield rule '{name}'")
            self.assertIn("Security Violation", msg)

    # -------------------------------------------------------------------------
    # TEST 5: Whitelist Protection (Loopback, Local Interfaces, DNS, System)
    # -------------------------------------------------------------------------
    def test_06_whitelist_prevents_loopback_and_dns_blocking(self):
        protected_ips = [
            "127.0.0.1",
            "127.0.0.5",
            "127.0.1.1",
            "::1",
            "0.0.0.0",
            "8.8.8.8",
            "1.1.1.1"
        ]
        for ip in protected_ips:
            is_wl, desc = FirewallManager.is_ip_whitelisted(ip)
            self.assertTrue(is_wl, f"IP '{ip}' MUST be whitelisted. Got False.")

            # Attempting to block it must fail
            ok, msg = FirewallManager.block_ip(ip)
            self.assertFalse(ok, f"Blocking whitelisted IP '{ip}' must be rejected.")
            self.assertIn("whitelisted", msg.lower())

    def test_07_prevent_deletion_of_system_whitelist_entries(self):
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT id FROM ip_whitelist WHERE category = 'system' LIMIT 1")
        row = cursor.fetchone()
        conn.close()

        if row:
            sys_id = row["id"]
            # Attempt to delete via API
            resp = cls_client = self.client.delete(f"/api/whitelist/remove/{sys_id}")
            self.assertEqual(resp.status_code, 403)
            self.assertIn("protected and cannot be deleted", resp.get_json()["message"])

    # -------------------------------------------------------------------------
    # TEST 6: Strict Separation: Simulation Mode NEVER Executes netsh
    # -------------------------------------------------------------------------
    def test_08_simulation_mode_zero_os_impact(self):
        # In simulation mode, add a block
        test_ip = "198.51.100.77"
        ok, msg = FirewallManager.block_ip(test_ip, reason="Simulation Mode Test")
        self.assertTrue(ok)
        self.assertIn("SIMULATION mode", msg)

        # Verify DB records simulation
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT mode, rule_name FROM blocked_ips WHERE ip_address = ?", (test_ip,))
        entry = cursor.fetchone()
        conn.close()

        self.assertIsNotNone(entry)
        self.assertEqual(entry["mode"], "simulation")
        self.assertTrue(entry["rule_name"].startswith(FIREWALL_RULE_PREFIX) or entry["rule_name"].startswith(RULE_PREFIX_SIM))

        # Cleanup
        FirewallManager.unblock_ip(test_ip)

    # -------------------------------------------------------------------------
    # TEST 7: Explicit Confirmation Required for Real Firewall Mode
    # -------------------------------------------------------------------------
    def test_09_real_firewall_requires_explicit_confirmation(self):
        # Force mode to 'real' in DB for test
        conn = get_db_connection()
        conn.execute("UPDATE system_settings SET value = 'real' WHERE key = 'operation_mode'")
        conn.commit()
        conn.close()

        test_ip = "203.0.113.88"

        # 1. API request without confirm_real_block must fail with 400 confirmation_required
        resp = self.client.post("/api/firewall/block", json={
            "ip_address": test_ip,
            "direction": "inbound",
            "confirm_real_block": False
        })
        self.assertEqual(resp.status_code, 400)
        data = resp.get_json()
        self.assertEqual(data["status"], "confirmation_required")
        self.assertIn("Explicit confirmation required", data["message"])

        # Reset mode back to simulation
        FirewallManager.set_operating_mode("simulation")

    # -------------------------------------------------------------------------
    # TEST 8: Autonomous Defense Limited to Simulation Only
    # -------------------------------------------------------------------------
    def test_10_simulator_auto_defense_strictly_simulation(self):
        # Generate simulated packet
        packet = packet_simulator.generate_single_packet()
        self.assertIn("source_ip", packet)
        self.assertIn("status", packet)

        # Check that all auto-blocked entries are strictly marked as 'simulation'
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM blocked_ips WHERE rule_name LIKE '%AUTO%' AND mode != 'simulation'")
        non_sim_auto_rules = cursor.fetchone()[0]
        conn.close()
        self.assertEqual(non_sim_auto_rules, 0, "Autonomous rules must NEVER be assigned to real firewall mode!")

    # -------------------------------------------------------------------------
    # TEST 9: Local-Only Client Access & Host Header Validation
    # -------------------------------------------------------------------------
    def test_11_local_only_access_enforcement(self):
        # Request with external IP (e.g. 192.168.1.50) must be rejected with 403
        resp = self.client.get("/api/dashboard/stats", environ_overrides={"REMOTE_ADDR": "192.168.1.50"})
        self.assertEqual(resp.status_code, 403)
        self.assertIn("restricted to local loopback", resp.get_json()["message"])

        # Request with local loopback IP must succeed
        resp_local = self.client.get("/api/dashboard/stats", environ_overrides={"REMOTE_ADDR": "127.0.0.1"})
        self.assertEqual(resp_local.status_code, 200)

    def test_12_host_header_validation(self):
        # Request with malicious / external Host header (DNS rebinding attack) must be rejected
        resp = self.client.get("/api/dashboard/stats", headers={"Host": "evil-attacker.com"})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("Invalid Host Header", resp.get_json()["message"])

    def test_13_csrf_cross_origin_blocking(self):
        # State-changing POST request with malicious Origin header must be rejected with 403
        resp = self.client.post("/api/firewall/block", 
                                json={"ip_address": "198.51.100.99"},
                                headers={"Origin": "https://malicious-site.com"})
        self.assertEqual(resp.status_code, 403)
        self.assertIn("Cross-Origin Request Blocked", resp.get_json()["message"])

if __name__ == "__main__":
    unittest.main()

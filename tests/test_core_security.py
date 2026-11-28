import sys
import os
import unittest
import json
import sqlite3
import ipaddress
import socket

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
from core.logger import log_security_event

class NetShieldCoreSecurityTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        init_database()

    def setUp(self):
        # Reset mode to simulation
        conn = get_db_connection()
        conn.execute("UPDATE system_settings SET value = 'simulation' WHERE key = 'operation_mode'")
        conn.commit()
        conn.close()

    # -------------------------------------------------------------------------
    # TEST 1: Database Initialization and Persistence
    # -------------------------------------------------------------------------
    def test_01_database_tables_and_persistence(self):
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = {row[0] for row in cursor.fetchall()}

        required_tables = {
            "system_settings", "blocked_ips", "firewall_rules",
            "security_logs", "ip_whitelist", "traffic_history"
        }
        for t in required_tables:
            self.assertIn(t, tables, f"Missing required database table: {t}")

        # Check default settings exist
        cursor.execute("SELECT value FROM system_settings WHERE key = 'operation_mode'")
        row = cursor.fetchone()
        self.assertIsNotNone(row)
        conn.close()

    # -------------------------------------------------------------------------
    # TEST 2: IP Address Validation (IPv4, IPv6, CIDR, Injections)
    # -------------------------------------------------------------------------
    def test_02_ip_validation_valid_formats(self):
        valid_cases = [
            ("192.168.1.1", "192.168.1.1"),
            ("10.0.0.0/24", "10.0.0.0/24"),
            ("172.16.50.4", "172.16.50.4"),
            ("2001:db8::1", "2001:db8::1"),
            ("fe80::1", "fe80::1"),
            ("2001:db8::/32", "2001:db8::/32"),
            ("198.51.100.254", "198.51.100.254")
        ]
        for raw, expected in valid_cases:
            ok, res = FirewallManager.validate_ip(raw)
            self.assertTrue(ok, f"Expected valid IP for '{raw}', got: {res}")
            self.assertEqual(res, expected)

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
            "2001:xyz::1",
            "192.168.1.1' OR '1'='1"
        ]
        for inv in invalid_ips:
            ok, res = FirewallManager.validate_ip(inv)
            self.assertFalse(ok, f"Expected invalid IP for '{inv}', but was accepted: {res}")

    # -------------------------------------------------------------------------
    # TEST 3: Command Injection Defense in Port and Protocol
    # -------------------------------------------------------------------------
    def test_04_sanitize_port(self):
        # Valid ports
        for p in ["ANY", "80", "443", "3389", "80-90", "80,443,8080"]:
            ok, val = sanitize_port(p)
            self.assertTrue(ok, f"Port '{p}' should be valid, got {val}")

        # Malicious / invalid ports
        for p in ["80; netsh", "80 | dir", "80 action=allow", "80\n", "abc", "80 443", "80'"]:
            ok, val = sanitize_port(p)
            self.assertFalse(ok, f"Port '{p}' should be rejected, but was accepted")

    def test_05_sanitize_protocol(self):
        # Valid protocols
        for pr in ["TCP", "UDP", "ICMPv4", "ICMPv6", "ANY"]:
            ok, val = sanitize_protocol(pr)
            self.assertTrue(ok, f"Protocol '{pr}' should be valid")

        # Malicious / invalid protocols
        for pr in ["TCP; dir", "IP", "RAW", "HTTP", "TCP action=allow", ""]:
            ok, val = sanitize_protocol(pr)
            self.assertFalse(ok, f"Protocol '{pr}' should be rejected")

    # -------------------------------------------------------------------------
    # TEST 4: NetShield-Only Firewall Rule Deletion (Prevent Arbitrary Rule Deletion)
    # -------------------------------------------------------------------------
    def test_06_prevent_arbitrary_firewall_rule_deletion(self):
        dangerous_rule_names = [
            "all",
            "Core Networking - DNS (UDP-Out)",
            "Windows Defender Firewall Remote Management",
            "Allow Web Traffic",
            "MY_CUSTOM_RULE",
            "ANY_RULE_NAME",
            "NETSHIELD; dir",
            "NETSHIELD_BLOCK_&& calc"
        ]
        for name in dangerous_rule_names:
            ok, msg = delete_real_firewall_rule(name)
            self.assertFalse(ok, f"delete_real_firewall_rule should reject non-NetShield rule '{name}'")

    # -------------------------------------------------------------------------
    # TEST 5: Whitelist Protection (Loopback, Local Interfaces, DNS, System)
    # -------------------------------------------------------------------------
    def test_07_whitelist_prevents_loopback_and_dns_blocking(self):
        protected_ips = [
            "127.0.0.1",
            "127.0.0.5",
            "127.0.1.1",
            "127.0.0.0/8",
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

    def test_08_dynamic_local_management_ip_protection(self):
        local_ips = FirewallManager.get_local_management_ips()
        self.assertIn("127.0.0.1", local_ips)
        self.assertIn("::1", local_ips)

        for lip in local_ips:
            is_wl, desc = FirewallManager.is_ip_whitelisted(lip)
            self.assertTrue(is_wl, f"Local host IP '{lip}' must be protected by whitelist")

    # -------------------------------------------------------------------------
    # TEST 6: Strict Separation: Simulation Mode NEVER Executes netsh
    # -------------------------------------------------------------------------
    def test_09_simulation_mode_zero_os_impact(self):
        test_ip = "198.51.100.199"
        ok, msg = FirewallManager.block_ip(test_ip, reason="Simulation Mode Unit Test")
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

        # Cleanup
        FirewallManager.unblock_ip(test_ip)

    # -------------------------------------------------------------------------
    # TEST 7: Explicit Confirmation Required for Real Firewall Mode
    # -------------------------------------------------------------------------
    def test_10_real_firewall_requires_explicit_confirmation(self):
        # Switch mode in DB to real
        conn = get_db_connection()
        conn.execute("UPDATE system_settings SET value = 'real' WHERE key = 'operation_mode'")
        conn.commit()
        conn.close()

        test_ip = "203.0.113.88"

        # Calling block_ip without confirm_real=True must fail with explicit confirmation message
        ok, msg = FirewallManager.block_ip(test_ip, confirm_real=False)
        self.assertFalse(ok)
        self.assertIn("EXPLICIT_CONFIRMATION_REQUIRED", msg)

        # Reset mode back to simulation
        FirewallManager.set_operating_mode("simulation")

    # -------------------------------------------------------------------------
    # TEST 8: Autonomous Defense Limited to Simulation Only
    # -------------------------------------------------------------------------
    def test_11_simulator_auto_defense_strictly_simulation(self):
        packet = packet_simulator.generate_single_packet()
        self.assertIn("source_ip", packet)
        self.assertIn("status", packet)

        # Check database: ANY autonomous defense rules must be strictly 'simulation'
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM blocked_ips WHERE rule_name LIKE '%AUTO%' AND mode != 'simulation'")
        non_sim = cursor.fetchone()[0]
        conn.close()
        self.assertEqual(non_sim, 0, "Autonomous threat rules MUST NEVER be created in real firewall mode!")

    # -------------------------------------------------------------------------
    # TEST 9: System Whitelist Protection Against Deletion
    # -------------------------------------------------------------------------
    def test_12_system_whitelist_entries_exist(self):
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT ip_address FROM ip_whitelist WHERE category = 'system'")
        sys_entries = {row[0] for row in cursor.fetchall()}
        conn.close()

        self.assertIn("127.0.0.1", sys_entries)
        self.assertIn("::1", sys_entries)

if __name__ == "__main__":
    unittest.main()

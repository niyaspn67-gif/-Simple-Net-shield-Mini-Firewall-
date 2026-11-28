import ipaddress
import re
import socket
from datetime import datetime
from config import RULE_PREFIX_REAL, RULE_PREFIX_SIM, FIREWALL_RULE_PREFIX
from core.database import get_db_connection
from core.logger import log_security_event
from core.sim_firewall import sim_firewall
from core.real_firewall import (
    is_admin,
    get_real_firewall_status,
    add_real_firewall_rule,
    delete_real_firewall_rule,
    list_real_netshield_rules
)

class FirewallManager:
    """
    Central Coordinator for the NETSHIELD Security Engine.
    Dispatches firewall modifications to either Real Windows Defender Firewall
    or Simulation Engine based on active operating mode.
    Guarantees strict separation between real and simulated operations.
    """

    @staticmethod
    def get_local_management_ips():
        """
        Dynamically discover current host/management IPs to protect against self-containment.
        Returns a set of canonical IP strings.
        """
        local_ips = {"127.0.0.1", "::1"}
        try:
            hostname = socket.gethostname()
            # Get all host IPs
            _, _, ip_list = socket.gethostbyname_ex(hostname)
            for ip in ip_list:
                local_ips.add(ip)
        except Exception:
            pass
        return local_ips

    @staticmethod
    def get_current_mode():
        """Retrieve current operating mode: 'simulation' or 'real'."""
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute("SELECT value FROM system_settings WHERE key = 'operation_mode'")
            row = cursor.fetchone()
            conn.close()
            return row["value"] if row else "simulation"
        except Exception:
            return "simulation"

    @staticmethod
    def set_operating_mode(new_mode):
        """
        Switch between 'simulation' and 'real' modes.
        Enforces administrator privilege check before activating Real mode.
        """
        new_mode = new_mode.lower().strip()
        if new_mode not in ["simulation", "real"]:
            return False, "Invalid mode. Choose 'simulation' or 'real'."

        if new_mode == "real":
            admin_ok = is_admin()
            if not admin_ok:
                return False, "Switching to Real Firewall Mode requires Windows Administrator privileges. Please run NetShield as Administrator."

        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("UPDATE system_settings SET value = ?, updated_at = CURRENT_TIMESTAMP WHERE key = 'operation_mode'", (new_mode,))
        conn.commit()
        conn.close()

        log_security_event(
            action="MODE_CHANGE",
            severity="ALERT",
            details=f"Operating mode successfully switched to: {new_mode.upper()} MODE",
            mode=new_mode
        )
        return True, f"Firewall mode set to {new_mode.upper()}"

    @staticmethod
    def validate_ip(ip_str):
        """
        Validate single IPv4, IPv6, or CIDR network string.
        Returns (is_valid: bool, canonical_string_or_error: str)
        """
        if not ip_str or not isinstance(ip_str, str):
            return False, "IP address cannot be empty."
        ip_str = ip_str.strip()
        try:
            if "/" in ip_str:
                net = ipaddress.ip_network(ip_str, strict=False)
                return True, str(net)
            else:
                addr = ipaddress.ip_address(ip_str)
                return True, str(addr)
        except ValueError:
            return False, f"Invalid IP address or CIDR notation: '{ip_str}'"

    @staticmethod
    def is_ip_whitelisted(ip_str):
        """
        Robust whitelist protection:
        1. Checks loopback (127.0.0.0/8, ::1)
        2. Checks all local management/host interface IPs
        3. Checks database whitelist table with network overlap support
        """
        valid, clean_target = FirewallManager.validate_ip(ip_str)
        if not valid:
            return False, "Invalid IP format"

        # Parse target network
        try:
            target_net = ipaddress.ip_network(clean_target, strict=False) if "/" in clean_target else ipaddress.ip_network(f"{clean_target}/32" if ":" not in clean_target else f"{clean_target}/128")
        except Exception:
            return False, "IP parsing error"

        # 1. Hardcoded loopback and default route protection
        if target_net.is_loopback:
            return True, "Protected loopback interface"
        
        loopback_v4_net = ipaddress.ip_network("127.0.0.0/8")
        if target_net.overlaps(loopback_v4_net):
            return True, "Protected IPv4 loopback block (127.0.0.0/8)"

        default_route_v4 = ipaddress.ip_network("0.0.0.0/32")
        if target_net == default_route_v4:
            return True, "Protected default route"

        # 2. Check dynamic local management IPs
        local_ips = FirewallManager.get_local_management_ips()
        for lip in local_ips:
            try:
                lip_net = ipaddress.ip_network(f"{lip}/32" if ":" not in lip else f"{lip}/128")
                if target_net.overlaps(lip_net):
                    return True, f"Protected active local management interface ({lip})"
            except Exception:
                continue

        # 3. Check database whitelist table
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT ip_address, description FROM ip_whitelist")
        rows = cursor.fetchall()
        conn.close()

        for r in rows:
            wl_entry = r["ip_address"].strip()
            desc = r["description"] or "Whitelisted address"
            try:
                wl_net = ipaddress.ip_network(wl_entry, strict=False) if "/" in wl_entry else ipaddress.ip_network(f"{wl_entry}/32" if ":" not in wl_entry else f"{wl_entry}/128")
                if target_net.overlaps(wl_net):
                    return True, f"Whitelisted: {desc} ({wl_entry})"
            except Exception:
                if clean_target == wl_entry:
                    return True, desc

        return False, None

    @staticmethod
    def block_ip(ip_address, direction="inbound", protocol="ANY", port="ANY",
                 threat_level="High", threat_type="Manual Block", reason="", 
                 expires_at=None, confirm_real=False):
        """
        Execute an IP block operation in current mode.
        SECURITY REQUIREMENT:
        - When operating in Real Firewall mode, confirm_real MUST be True.
          Requests without explicit confirmation are rejected to prevent accidental or CSRF-driven OS changes.
        """
        valid, clean_ip = FirewallManager.validate_ip(ip_address)
        if not valid:
            return False, clean_ip

        # Check whitelist protection
        whitelisted, desc = FirewallManager.is_ip_whitelisted(clean_ip)
        if whitelisted:
            return False, f"Block rejected: '{clean_ip}' is whitelisted ({desc})."

        mode = FirewallManager.get_current_mode()

        # Enforce explicit confirmation for Real Firewall operations
        if mode == "real":
            if not confirm_real:
                return False, "EXPLICIT_CONFIRMATION_REQUIRED: Real Firewall mode alters live Windows Defender Firewall rules. User confirmation must be explicitly provided."
            if not is_admin():
                return False, "Administrator privileges are required to modify Windows Defender Firewall."

        conn = get_db_connection()
        cursor = conn.cursor()

        # Check if already blocked in database
        cursor.execute("SELECT id, is_active FROM blocked_ips WHERE ip_address = ?", (clean_ip,))
        existing = cursor.fetchone()

        rule_names = []
        directions = ["inbound", "outbound"] if direction.lower() == "both" else [direction.lower()]

        for d in directions:
            if mode == "real":
                success, r_name = add_real_firewall_rule(clean_ip, direction=d, protocol=protocol, port=port)
                if not success:
                    conn.close()
                    return False, f"Real Firewall Error: {r_name}"
                rule_names.append(r_name)
            else:
                success, r_name = sim_firewall.add_rule(clean_ip, direction=d, protocol=protocol, port=port)
                rule_names.append(r_name)

            # Insert/Update firewall_rules table
            cursor.execute("""
                INSERT OR REPLACE INTO firewall_rules
                (rule_name, display_name, direction, action, remote_ip, protocol, local_port, remote_port, mode, is_enabled)
                VALUES (?, ?, ?, 'Block', ?, ?, ?, 'ANY', ?, 1)
            """, (r_name, f"NetShield Block: {clean_ip} ({d})", d.capitalize(), clean_ip, protocol, port, mode))

        primary_rule_name = rule_names[0] if rule_names else f"NETSHIELD_{clean_ip}"

        if existing:
            cursor.execute("""
                UPDATE blocked_ips 
                SET direction = ?, protocol = ?, port = ?, threat_level = ?, threat_type = ?,
                    reason = ?, mode = ?, rule_name = ?, expires_at = ?, is_active = 1
                WHERE ip_address = ?
            """, (direction.lower(), protocol, port, threat_level, threat_type, reason, mode, primary_rule_name, expires_at, clean_ip))
        else:
            cursor.execute("""
                INSERT INTO blocked_ips
                (ip_address, direction, protocol, port, threat_level, threat_type, reason, mode, rule_name, expires_at, is_active)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
            """, (clean_ip, direction.lower(), protocol, port, threat_level, threat_type, reason, mode, primary_rule_name, expires_at))

        conn.commit()
        conn.close()

        log_security_event(
            action="BLOCK_IP",
            severity=threat_level.upper() if threat_level.upper() in ["ALERT", "CRITICAL", "WARNING"] else "WARNING",
            source_ip=clean_ip,
            details=f"IP Block active ({direction.upper()}): {reason or threat_type}. Mode: {mode.upper()}",
            mode=mode
        )

        return True, f"Successfully blocked {clean_ip} ({direction.upper()}) in {mode.upper()} mode."

    @staticmethod
    def unblock_ip(ip_address):
        """
        Unblock an IP address and remove its firewall rules.
        Guarantees strict separation: Real firewall removal only occurs for rules
        specifically marked as real and starting with NetShield real prefixes.
        """
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute("SELECT * FROM blocked_ips WHERE ip_address = ?", (ip_address,))
        blocked_entry = cursor.fetchone()

        if not blocked_entry:
            conn.close()
            return False, f"IP '{ip_address}' is not in the blocklist."

        # Find associated firewall rules
        cursor.execute("SELECT rule_name, mode FROM firewall_rules WHERE remote_ip = ?", (ip_address,))
        associated_rules = cursor.fetchall()

        # Purge rules from appropriate engine based strictly on each rule's recorded mode
        for rule in associated_rules:
            r_name = rule["rule_name"]
            r_mode = rule["mode"]
            if r_mode == "real":
                # Real removal strictly for NetShield real rules
                delete_real_firewall_rule(r_name)
            else:
                sim_firewall.delete_rule(r_name)

        # Purge from database
        cursor.execute("DELETE FROM firewall_rules WHERE remote_ip = ?", (ip_address,))
        cursor.execute("DELETE FROM blocked_ips WHERE ip_address = ?", (ip_address,))

        conn.commit()
        conn.close()

        log_security_event(
            action="UNBLOCK_IP",
            severity="INFO",
            source_ip=ip_address,
            details=f"IP unblocked and rules cleared. Mode: {blocked_entry['mode'].upper()}",
            mode=blocked_entry["mode"]
        )

        return True, f"Successfully unblocked {ip_address} and cleared firewall rules."

    @staticmethod
    def get_firewall_health():
        """Retrieve aggregated firewall health and profile metrics."""
        mode = FirewallManager.get_current_mode()
        admin_status = is_admin()

        if mode == "real":
            real_stat = get_real_firewall_status()
            real_rules = list_real_netshield_rules()
            return {
                "mode": "real",
                "is_admin": admin_status,
                "profiles": real_stat.get("profiles", {}),
                "all_enabled": real_stat.get("all_enabled", False),
                "engine": real_stat.get("engine", "Windows Defender Firewall"),
                "active_rules_count": len(real_rules)
            }
        else:
            sim_stat = sim_firewall.get_status()
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM blocked_ips WHERE is_active = 1")
            sim_count = cursor.fetchone()[0]
            conn.close()
            return {
                "mode": "simulation",
                "is_admin": admin_status,
                "profiles": sim_stat["profiles"],
                "all_enabled": sim_stat["all_enabled"],
                "engine": sim_stat["engine"],
                "active_rules_count": sim_count
            }

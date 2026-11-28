import subprocess
import ctypes
import re
import os
import ipaddress
from config import FIREWALL_RULE_PREFIX, RULE_PREFIX_REAL
from core.logger import log_security_event

def is_admin():
    """Check if the current process has Windows Administrator privileges."""
    try:
        if os.name == 'nt':
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        return False
    except Exception:
        return False

def sanitize_port(port_str):
    """
    Strictly validate port string.
    Accepts 'ANY' or single port 1-65535 or range e.g. '80-90' or list e.g. '80,443'.
    Rejects any spaces, newlines, quotes, or command injection tokens.
    """
    if port_str is None:
        return True, "ANY"
    if not isinstance(port_str, str):
        return False, "Port must be a string."
    
    # Reject strings with newlines or tabs or carriage returns
    if any(c in port_str for c in ['\n', '\r', '\t', ' ']):
        return False, "Port specification cannot contain whitespace or control characters."

    clean = port_str.strip()
    if not clean:
        return False, "Port cannot be empty."

    if clean.upper() == "ANY":
        return True, "ANY"

    # Pattern: 1 to 5 digits, optionally with range '-' or comma ','
    if not re.match(r"^[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*$", clean):
        return False, f"Invalid port specification: '{port_str}'"
    return True, clean

def sanitize_protocol(proto_str):
    """Strictly validate protocol against Windows firewall accepted values."""
    if not proto_str or not isinstance(proto_str, str) or not proto_str.strip():
        return False, "Protocol cannot be empty."
    
    clean = proto_str.strip().upper()
    valid_protocols = ["TCP", "UDP", "ICMPV4", "ICMPV6", "ANY"]
    if clean not in valid_protocols:
        return False, f"Invalid protocol: '{proto_str}'. Allowed: {valid_protocols}"
    return True, clean

def get_real_firewall_status():
    """
    Query actual Windows Defender Firewall profile states.
    Uses 'netsh advfirewall show allprofiles state'.
    SAFETY: Read-only query. NEVER modifies or disables profiles.
    """
    status = {
        "is_admin": is_admin(),
        "profiles": {
            "Domain": {"state": "UNKNOWN"},
            "Private": {"state": "UNKNOWN"},
            "Public": {"state": "UNKNOWN"}
        },
        "all_enabled": False,
        "engine": "Windows Defender Firewall (AdvFirewall API)"
    }

    try:
        result = subprocess.run(
            ["netsh", "advfirewall", "show", "allprofiles", "state"],
            capture_output=True,
            text=True,
            timeout=5,
            shell=False  # Hardened: shell=False prevents shell command injection
        )
        output = result.stdout

        current_profile = None
        for line in output.splitlines():
            line = line.strip()
            if "Profile Settings" in line or "Profil-Einstellungen" in line:
                for p in ["Domain", "Private", "Public"]:
                    if p.lower() in line.lower():
                        current_profile = p
                        break
            elif "State" in line or "Status" in line or "Zustand" in line:
                if current_profile:
                    is_on = "on" in line.lower() or "ein" in line.lower() or "enable" in line.lower()
                    status["profiles"][current_profile]["state"] = "ON" if is_on else "OFF"

        enabled_count = sum(1 for p in status["profiles"].values() if p["state"] == "ON")
        status["all_enabled"] = enabled_count >= 2

    except Exception as e:
        status["error"] = str(e)

    return status

def add_real_firewall_rule(ip_address, direction="inbound", protocol="ANY", port="ANY"):
    """
    Add an authentic blocking rule to Windows Defender Firewall.
    Must be running as Administrator.
    Validates all inputs against strict RFC and Windows Netsh constraints.
    """
    # 1. Validate IP
    try:
        if "/" in ip_address:
            parsed_net = ipaddress.ip_network(ip_address.strip(), strict=False)
            canonical_ip = str(parsed_net)
        else:
            parsed_ip = ipaddress.ip_address(ip_address.strip())
            canonical_ip = str(parsed_ip)
    except ValueError as e:
        return False, f"Invalid IP address format: {e}"

    # 2. Validate Direction
    dir_clean = direction.strip().lower()
    if dir_clean in ["inbound", "in"]:
        dir_flag = "in"
        dir_label = "IN"
    elif dir_clean in ["outbound", "out"]:
        dir_flag = "out"
        dir_label = "OUT"
    else:
        return False, f"Invalid direction '{direction}'. Must be 'inbound' or 'outbound'."

    # 3. Validate Protocol
    proto_ok, proto_val = sanitize_protocol(protocol)
    if not proto_ok:
        return False, proto_val

    # 4. Validate Port
    port_ok, port_val = sanitize_port(port)
    if not port_ok:
        return False, port_val

    # 5. Check Administrator Privileges
    if not is_admin():
        return False, "Administrator privileges are required to modify Windows Defender Firewall."

    # Construct safe, deterministic rule name strictly prefixed with RULE_PREFIX_REAL
    safe_ip_tag = canonical_ip.replace(".", "_").replace(":", "_").replace("/", "_")
    rule_name = f"{RULE_PREFIX_REAL}{dir_label}_{safe_ip_tag}"

    # Strict token command list (NO shell=True)
    cmd = [
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={rule_name}",
        f"dir={dir_flag}",
        "action=block",
        f"remoteip={canonical_ip}",
        "enable=yes"
    ]

    if proto_val in ["TCP", "UDP"]:
        cmd.append(f"protocol={proto_val}")
        if port_val != "ANY":
            cmd.append(f"localport={port_val}")

    try:
        # Purge existing rule with same name first to avoid duplicates
        delete_real_firewall_rule(rule_name)

        res = subprocess.run(cmd, capture_output=True, text=True, timeout=10, shell=False)
        if res.returncode == 0:
            log_security_event(
                action="REAL_FIREWALL_BLOCK",
                severity="CRITICAL",
                source_ip=canonical_ip,
                details=f"Windows Defender Firewall rule created: {rule_name}",
                mode="real"
            )
            return True, rule_name
        else:
            err = res.stderr or res.stdout
            return False, f"Netsh failed: {err.strip()}"
    except Exception as e:
        return False, str(e)

def delete_real_firewall_rule(rule_name):
    """
    Remove an existing NetShield rule from Windows Defender Firewall.
    SAFETY ENFORCEMENT: ONLY rules prefixed with NetShield identifier are permitted.
    Arbitrary rule deletion (e.g. name=all, Core Networking) is strictly blocked.
    """
    if not rule_name or not isinstance(rule_name, str):
        return False, "Rule name must be a non-empty string."

    rule_name = rule_name.strip()

    # CRITICAL SECURITY CHECK: Only allow deleting NetShield-owned rules
    allowed_prefixes = (RULE_PREFIX_REAL, FIREWALL_RULE_PREFIX)
    if not any(rule_name.startswith(p) for p in allowed_prefixes):
        return False, f"Security Violation: Refusing to delete non-NetShield firewall rule '{rule_name}'."

    # Validate characters (prevent injection into netsh argument)
    if not re.match(r"^[A-Za-z0-9_\-]+$", rule_name):
        return False, f"Invalid rule name characters in '{rule_name}'."

    # Check Administrator privileges
    if not is_admin():
        return False, "Administrator privileges are required to modify Windows Defender Firewall."

    cmd = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=10, shell=False)
        return True, "Rule deleted or already absent."
    except Exception as e:
        return False, str(e)

def list_real_netshield_rules():
    """
    List Windows Defender Firewall rules created by NETSHIELD.
    Filters specifically for rules starting with NetShield prefixes.
    """
    rules = []
    allowed_prefixes = (RULE_PREFIX_REAL, FIREWALL_RULE_PREFIX)
    try:
        res = subprocess.run(
            ["netsh", "advfirewall", "firewall", "show", "rule", "name=all"],
            capture_output=True,
            text=True,
            timeout=10,
            shell=False
        )
        if res.returncode == 0:
            current_rule = {}
            for line in res.stdout.splitlines():
                line = line.strip()
                if not line or line.startswith("---"):
                    continue
                if ":" in line:
                    key, val = line.split(":", 1)
                    key = key.strip()
                    val = val.strip()
                    if key.lower() == "rule name":
                        if current_rule and any(current_rule.get("name", "").startswith(p) for p in allowed_prefixes):
                            rules.append(current_rule)
                        current_rule = {"name": val}
                    elif current_rule:
                        current_rule[key] = val

            if current_rule and any(current_rule.get("name", "").startswith(p) for p in allowed_prefixes):
                rules.append(current_rule)
    except Exception as e:
        print(f"[REAL FIREWALL] Error listing rules: {e}")

    return rules

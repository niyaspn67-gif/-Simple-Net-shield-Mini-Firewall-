from datetime import datetime
from config import FIREWALL_RULE_PREFIX

class SimulatedFirewall:
    """
    Simulation Mode Firewall Engine.
    Emulates all Windows Defender Firewall operations in a sandbox environment.
    GUARANTEE: Absolutely zero changes are made to the real Windows operating system or firewall.
    """
    def __init__(self):
        self.mode = "simulation"
        self.virtual_profiles = {
            "Domain": {"state": "ON", "policy": "BlockInbound, AllowOutbound"},
            "Private": {"state": "ON", "policy": "BlockInbound, AllowOutbound"},
            "Public": {"state": "ON", "policy": "BlockInbound, AllowOutbound"}
        }

    def get_status(self):
        """Return simulated Windows Defender Firewall status."""
        return {
            "is_admin": False,
            "simulated": True,
            "profiles": self.virtual_profiles,
            "all_enabled": True,
            "engine": "Virtual NetShield Sandbox (Safe Simulation Mode)"
        }

    def add_rule(self, ip_address, direction="inbound", protocol="ANY", port="ANY"):
        """Simulate creating a firewall rule."""
        safe_ip_tag = ip_address.replace(".", "_").replace(":", "_").replace("/", "_")
        rule_name = f"{FIREWALL_RULE_PREFIX}SIM_{direction.upper()}_{safe_ip_tag}"
        return True, rule_name

    def delete_rule(self, rule_name):
        """Simulate removing a firewall rule."""
        return True, f"Simulated rule {rule_name} removed safely."

sim_firewall = SimulatedFirewall()

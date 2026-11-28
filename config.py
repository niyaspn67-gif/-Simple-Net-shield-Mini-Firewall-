import os
from pathlib import Path

# Base paths
BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = os.path.join(BASE_DIR, "netshield.db")

# Application Settings
APP_NAME = "NETSHIELD"
APP_VERSION = "1.0.0"
APP_SUBTITLE = "Mini Firewall & IP Blocking System for Windows"

# Security Engine Defaults
DEFAULT_MODE = "simulation"  # 'simulation' or 'real'
FIREWALL_RULE_PREFIX = "NETSHIELD_BLOCK_"
RULE_PREFIX_REAL = "NETSHIELD_REAL_"
RULE_PREFIX_SIM = "NETSHIELD_SIM_"
POLL_INTERVAL_SECONDS = 3

# Network Safety Whitelist (Default protected IPs/subnets)
DEFAULT_WHITELIST = [
    {"ip": "127.0.0.1", "description": "Localhost IPv4 loopback", "category": "system"},
    {"ip": "127.0.0.0/8", "description": "IPv4 loopback network block", "category": "system"},
    {"ip": "::1", "description": "IPv6 loopback", "category": "system"},
    {"ip": "0.0.0.0", "description": "Default route", "category": "system"},
    {"ip": "8.8.8.8", "description": "Google Public DNS Primary", "category": "dns"},
    {"ip": "8.8.4.4", "description": "Google Public DNS Secondary", "category": "dns"},
    {"ip": "1.1.1.1", "description": "Cloudflare DNS Primary", "category": "dns"},
    {"ip": "1.0.0.1", "description": "Cloudflare DNS Secondary", "category": "dns"},
]

# Server config - Local Loopback Only
SERVER_HOST = "127.0.0.1"
SERVER_PORT = 5000
DEBUG_MODE = False  # Hardened: Disabled interactive Werkzeug debugger in production
SECRET_KEY = os.urandom(32).hex()

# Allowed local hosts for DNS rebinding protection
ALLOWED_HOSTS = ["127.0.0.1", "localhost", "127.0.0.1:5000", "localhost:5000"]

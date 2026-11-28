# NETSHIELD – Mini Firewall and IP Blocking System

[![Windows 10/11 Compatible](https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011-blue?logo=windows)](https://www.microsoft.com/windows)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-cyan?logo=python)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Backend-Flask%203.0-00f0ff?logo=flask)](https://flask.palletsprojects.com/)
[![SQLite](https://img.shields.io/badge/Database-SQLite3-green?logo=sqlite)](https://www.sqlite.org/)
[![Cybersecurity](https://img.shields.io/badge/Defense-Windows%20Defender%20Firewall-crimson)](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/)

**NETSHIELD** is an enterprise-grade Windows cybersecurity application designed to provide interactive IP containment, automated intrusion detection, and bidirectional firewall rule management. It seamlessly bridges a sleek dark cybersecurity dashboard with native **Windows Defender Firewall** (`netsh advfirewall`) and an isolated, safe **Simulation Engine**.

---

## Architecture Overview

```
                      +---------------------------------------+
                      |       NETSHIELD CYBER INTERFACE       |
                      |   Modern Dark Dashboard (HTML/CSS/JS) |
                      +---------------------------------------+
                                          | REST API (HTTP)
                                          v
                      +---------------------------------------+
                      |         PYTHON FLASK BACKEND          |
                      |   Endpoints / Blueprints / Validation |
                      +---------------------------------------+
                                          |
                      +---------------------------------------+
                      |           FIREWALL MANAGER            |
                      |   Whitelisting / IP & CIDR Validation  |
                      +-------------------+-------------------+
                                          |
                 +------------------------+------------------------+
                 |                                                 |
                 v (Simulation Mode)                               v (Real Mode)
    +--------------------------+                      +--------------------------+
    |    SIMULATION ENGINE     |                      |  WINDOWS DEFENDER FIREWALL|
    | - Zero OS Impact         |                      | - Elevated Windows Admin |
    | - Virtual Packet Dropper |                      | - Native `netsh` API     |
    | - Traffic Flow Generator |                      | - Enforced OS Rules      |
    +--------------------------+                      +--------------------------+
                 |                                                 |
                 +------------------------+------------------------+
                                          |
                                          v
                      +---------------------------------------+
                      |            SQLITE DATABASE            |
                      |  - Blocked IPs & Threat Dossiers      |
                      |  - Windows Firewall Rule Registry     |
                      |  - Security Audit Trail & Event Logs  |
                      |  - Protected IP Whitelist             |
                      +---------------------------------------+
```

---

## Core Capabilities

1. **Dual Operating Modes**:
   - **Simulation Mode (Safe Sandbox)**: All operations, packet drops, and threat detections are emulated internally. **Guaranteed zero modifications to real Windows firewall rules.** Ideal for demonstrations, student labs, and safe testing.
   - **Real Firewall Mode**: Programmatically registers and removes authentic **Windows Defender Firewall** blocking rules via native Windows APIs (`netsh advfirewall firewall`).
2. **IP Blocking & Containment**:
   - Directional containment: **Inbound**, **Outbound**, or **Both**.
   - Protocol filtering: TCP, UDP, ICMP, or ANY.
   - Specific port targeting or all ports.
   - Threat categorization (RDP/SSH Brute Force, SMB Reconnaissance, DDoS Floods, Malware C2, Port Scans).
3. **Firewall Health & Profile Telemetry**:
   - Monitors Windows Defender Firewall profile states (**Domain**, **Private**, **Public**).
   - Real-time rule count verification and synchronization.
4. **Autonomous Threat Defense**:
   - Built-in live network packet traffic generator.
   - Intercepts suspicious traffic against active block rules.
   - Autonomous defense heuristic: Automatically blocks aggressive threats scoring $\ge 88/100$.
5. **Protected Whitelist Directory**:
   - Protects critical infrastructure from accidental blocking (Localhost `127.0.0.1`, `::1`, DNS `8.8.8.8`, `1.1.1.1`, Local Gateway).
6. **Security Audit Logs & Forensics**:
   - Structured audit trails recording timestamps, IP, severity, action, port, and details.
   - Filter by severity and action.
   - Instant export to **CSV** or **JSON** for security reporting.

---

## Project Structure

```
d:\project\
│   app.py                     # Application entrypoint & Blueprint wiring
│   config.py                  # Core configuration & defaults
│   requirements.txt           # Python dependencies (Flask >= 3.0)
│   README.md                  # Comprehensive documentation
│   setup.bat                  # One-click Windows setup script
│   run.bat                    # Launch in Standard User / Simulation Mode
│   run_admin.bat              # Launch with Administrator UAC (for Real Firewall)
│
├── core/
│   ├── __init__.py
│   ├── database.py            # SQLite schema initialization & connection manager
│   ├── firewall_manager.py    # Master coordinator routing to Real or Sim engine
│   ├── real_firewall.py       # Windows Defender Firewall native controller
│   ├── sim_firewall.py        # Safe virtual simulation engine
│   ├── packet_simulator.py    # Network traffic generator & auto-defense engine
│   └── logger.py              # Security audit logging engine
│
├── routes/
│   ├── __init__.py
│   ├── api_dashboard.py       # Dashboard statistics & health telemetry
│   ├── api_firewall.py        # IP blocking, unblocking, rule sync, IP inspect
│   ├── api_logs.py            # Security audit logs retrieval, clear, and export
│   ├── api_simulator.py       # Traffic generator controls and packet stream
│   └── api_whitelist.py       # Whitelist IP management
│
├── static/
│   ├── css/
│   │   ├── style.css          # Dark cybersecurity UI design system
│   │   └── animations.css     # Cyber pulses, radar scanlines, glow effects
│   └── js/
│       ├── app.js             # SPA router, toast notifications, modals
│       ├── dashboard.js       # Real-time metrics polling & Chart.js integration
│       ├── blocklist.js       # IP containment table, unblock, inspect dossier
│       ├── rules.js           # Windows Firewall rules view & re-sync
│       ├── logs.js            # Audit log viewer, filters, and CSV/JSON export
│       ├── simulator.js       # Live packet waterfall stream & test trigger
│       └── settings.js        # Mode switcher & Whitelist manager
│
└── templates/
    └── index.html             # Responsive Single Page Application interface
```

---

## Prerequisites & Installation

### Requirements
- **Operating System**: Windows 10 or Windows 11 (64-bit recommended)
- **Python**: Python 3.11 or later ([Download Python](https://www.python.org/downloads/windows/))
  - *Ensure you check **"Add Python to PATH"** during setup.*

### Step 1: Automated Installation
Open Command Prompt or PowerShell in the project directory (`d:\project`), then run:
```cmd
setup.bat
```
`setup.bat` will:
1. Verify Python availability.
2. Create an isolated virtual environment (`.venv`).
3. Install required packages from `requirements.txt`.
4. Initialize the SQLite database schema (`netshield.db`) with baseline security rules.

---

## How to Run on Windows

### Option A: Standard User / Simulation Mode (Recommended for testing)
To run in **Simulation Mode** (which requires no special permissions and never alters your actual Windows firewall):
```cmd
run.bat
```
Or directly via Python:
```cmd
python app.py
```
Open your browser and navigate to:
```
http://127.0.0.1:5000
```

### Option B: Real Firewall Mode (Windows Defender Integration)
To allow NETSHIELD to add and remove actual firewall rules in **Windows Defender Firewall**:
1. Right-click **`run_admin.bat`** and select **"Run as Administrator"**.
2. Accept the Windows User Account Control (UAC) elevation prompt.
3. Once running, open `http://127.0.0.1:5000` in your browser.
4. Navigate to **System Settings** in the sidebar.
5. Select **"Real Firewall Mode (Windows Defender)"** and click **"Apply Mode Change"**.

---

## Operating Instructions & Demonstration Walkthrough

### 1. Cybersecurity Dashboard
- **Active Blocked IPs**: Real-time counter of IPs currently contained.
- **Intercepted Packets**: Live tally of dropped packets.
- **Firewall Health**: Real-time telemetry on Windows Defender Domain, Private, and Public profiles.
- **Threat Analytics**: Interactive Chart.js charts detailing severity breakdown and attack vectors.

### 2. IP Containment (Blocklist)
- Click **"Block IP Address"** in the top navigation or use the **Quick IP Containment** card on the dashboard.
- Enter an IP (e.g. `198.51.100.99`), select Direction (`Inbound`), Severity (`Critical`), and Attack Type (`RDP Brute Force`).
- Click **"Apply Containment Rule"**.
- View the IP appear instantly in the blocklist table.
- Click **"Inspect"** to view its calculated threat score dossier, or **"Unblock"** to restore network access.

### 3. Traffic Simulator & Autonomous Defense
- Navigate to **"Traffic Simulator"** in the sidebar.
- Watch the live packet waterfall stream intercepting network packets.
- Click **"Send Test Packet"** to inject a simulated intrusion attempt.
- If an aggressive threat is detected ($\ge 88$ threat score), watch NetShield autonomously block the IP and log the event!

### 4. Security Audit Logs & Forensics Export
- Navigate to **"Security Logs"**.
- Filter events by severity (`CRITICAL`, `ALERT`, `WARNING`, `INFO`) or action (`BLOCK_IP`, `UNBLOCK_IP`, `PACKET_DROP`).
- Click **"Export CSV"** or **"Export JSON"** to download forensic audit logs for compliance.

### 5. Whitelist Protection
- Critical system addresses (`127.0.0.1`, `::1`, DNS servers) are permanently protected.
- Attempting to block a whitelisted address is rejected with a safety alert to avoid accidental network lockout.

---

## Verifying Real Firewall Mode via PowerShell

When running in **Real Firewall Mode**, you can verify that rules were created in Windows Defender Firewall directly via PowerShell:
```powershell
Get-NetFirewallRule -Name "NETSHIELD_BLOCK_*" | Format-Table Name, DisplayName, Direction, Action, Enabled
```
To query a specific IP rule:
```powershell
netsh advfirewall firewall show rule name=all | Select-String -Pattern "NETSHIELD"
```

---

## Security & Design Philosophy

- **Zero-Trust Input Sanitization**: All IP addresses are strictly validated against RFC standards using Python's `ipaddress` library before reaching system commands.
- **Sandbox Safety**: Simulation mode guarantees that no operating system command is invoked.
- **Fail-Safe Whitelisting**: System gateways, localhost, and primary DNS resolvers cannot be blocked, preventing self-denial of service.

---

## License & Author
Created for Windows Cybersecurity Operations. NETSHIELD v1.0.0.
"# -Simple-Net-shield-Mini-Firewall-" 

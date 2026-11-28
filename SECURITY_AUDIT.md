# NETSHIELD – Comprehensive Cybersecurity & Code Audit Report

**Date of Audit:** November 28, 2026  
**Audited Target:** `D:\project` (NETSHIELD – Mini Firewall and IP Blocking System)  
**Classification:** Security Architecture, Defensive Hardening & Vulnerability Assessment  

---

## 1. Executive Summary

A comprehensive, end-to-end security audit was conducted on the **NETSHIELD** Windows cybersecurity application across all 15 Python modules, Flask REST API endpoints, SQLite schema definitions, frontend JavaScript controllers, and Windows Defender Firewall integration layers.

The audit verified code syntax, IP address parsing routines, command injection resistance, subprocess execution parameters, Windows Administrator privilege checks, whitelist safeguards, network exposure risks, and operating mode isolation.

All identified vulnerabilities have been remediated, verified with an automated test suite (12 core security unit tests executed and passed), and confirmed in the application codebase.

---

## 2. Vulnerabilities & Weaknesses Identified

During the audit, the following security vulnerabilities and design weaknesses were identified in the initial implementation:

### Vulnerability 1: Lack of Explicit Confirmation for Real Firewall Modifications
- **Severity:** High
- **Description:** When the application was toggled into Real Firewall Mode, any call to `/api/firewall/block` immediately executed live `netsh advfirewall` commands without requiring an explicit confirmation parameter. This could allow accidental OS firewall rule modification or unauthorized rule creation via automated requests.
- **Affected Files:** `core/firewall_manager.py`, `routes/api_firewall.py`, `static/js/blocklist.js`, `static/js/dashboard.js`.

### Vulnerability 2: Arbitrary Firewall Rule Deletion via Unbounded Rule Name
- **Severity:** High
- **Description:** `delete_real_firewall_rule(rule_name)` in `core/real_firewall.py` did not verify whether `rule_name` belonged to NetShield before issuing `netsh advfirewall firewall delete rule name=...`. Passing `rule_name="all"` or standard Windows system rule names (e.g., `Core Networking`) could delete non-NetShield firewall rules, potentially breaking system networking.
- **Affected Files:** `core/real_firewall.py`.

### Vulnerability 3: Incomplete Whitelist Protection for Subnets & Management IPs
- **Severity:** Medium
- **Description:** The initial whitelist check performed literal string matching against database rows. It did not dynamically detect the machine's local management IP addresses (LAN interface), did not check IPv4 loopback block coverage (`127.0.0.0/8`), and did not perform CIDR network overlap checks using `ipaddress`. Furthermore, the API endpoint `DELETE /api/whitelist/remove/<id>` allowed deleting system-critical entries (`127.0.0.1`, `::1`), exposing the system to self-containment.
- **Affected Files:** `core/firewall_manager.py`, `routes/api_whitelist.py`.

### Vulnerability 4: Parameter Injection Risks in `port` and `protocol` Arguments
- **Severity:** Medium
- **Description:** While `subprocess.run(shell=False)` was used, `netsh` parses key-value command line tokens. If `port` or `protocol` contained spaces, control characters, or embedded netsh syntax (e.g., `80 action=allow` or `80\n`), parameter injection or unexpected argument parsing could occur within netsh.
- **Affected Files:** `core/real_firewall.py`.

### Vulnerability 5: Missing Local Access Restrictions & CSRF Protections
- **Severity:** Medium
- **Description:** The Flask application ran with `DEBUG_MODE = True` (exposing Werkzeug interactive debugging features) and lacked middleware to verify that incoming client requests originated strictly from the local loopback interface (`127.0.0.1` / `::1`). Without Origin/Referer and Host header validation, a malicious webpage running in a local browser could potentially mount DNS rebinding or CSRF attacks against the local NetShield API.
- **Affected Files:** `config.py`, `app.py`.

### Vulnerability 6: Ambiguous Separation Between Simulation and Real Rule Names
- **Severity:** Low
- **Description:** Rule names in simulation mode and real mode shared overlapping prefix structures, making runtime auditing more complex.
- **Affected Files:** `config.py`, `core/firewall_manager.py`, `core/packet_simulator.py`.

---

## 3. Files Requiring Changes

The following files were modified to implement required security hardening:

| File Path | Nature of Changes |
|---|---|
| `config.py` | Disabled `DEBUG_MODE`, defined strict `RULE_PREFIX_REAL` (`NETSHIELD_REAL_`) and `RULE_PREFIX_SIM` (`NETSHIELD_SIM_`), added `ALLOWED_HOSTS` for DNS rebinding protection, expanded `DEFAULT_WHITELIST` with `127.0.0.0/8`. |
| `core/real_firewall.py` | Added strict `sanitize_port()` and `sanitize_protocol()` validators, enforced prefix validation in `delete_real_firewall_rule()` to reject non-NetShield rules, ensured `shell=False` on all subprocess invocations, sanitized IP addresses via `ipaddress`. |
| `core/firewall_manager.py` | Added dynamic host IP discovery (`get_local_management_ips()`), enhanced `is_ip_whitelisted()` with subnet overlap checks (`127.0.0.0/8`, `::1`, default route, host interfaces), added mandatory `confirm_real` parameter to `block_ip()`, enforced strict separation during rule removal. |
| `core/packet_simulator.py` | Strictly isolated autonomous threat detection to simulation sandbox only; guaranteed simulator never modifies Windows Defender Firewall. |
| `routes/api_firewall.py` | Added explicit `confirm_real_block` verification; returns HTTP 400 `confirmation_required` when real mode is active without confirmation. |
| `routes/api_whitelist.py` | Protected system whitelist entries (`category == 'system'`) against deletion. |
| `app.py` | Added `@app.before_request` security filter checking local loopback origin (`remote_addr`), Host header validation (DNS rebinding defense), and Origin/Referer CSRF defense for mutation requests. Added hardening HTTP response headers. |
| `static/js/blocklist.js` | Updated modal and quick block workflows to check operating mode; displays security confirmation dialog and sends `confirm_real_block: true` when operating in Real Firewall Mode. |
| `static/js/dashboard.js` | Added confirmation handling for quick containment submissions under Real mode. |
| `tests/test_core_security.py` | Automated unit test suite verifying all 12 security objectives. |

---

## 4. Fixes Implemented

### 4.1 Explicit Confirmation Requirement for Real Firewall Operations
- In `core/firewall_manager.py`, `block_ip()` now checks:
  ```python
  if mode == "real":
      if not confirm_real:
          return False, "EXPLICIT_CONFIRMATION_REQUIRED: Real Firewall mode alters live Windows Defender Firewall rules. User confirmation must be explicitly provided."
      if not is_admin():
          return False, "Administrator privileges are required to modify Windows Defender Firewall."
  ```
- In `routes/api_firewall.py`, if `current_mode == "real"` and `confirm_real_block` is not `True`, the API immediately halts execution and responds with status code `400` and `status: "confirmation_required"`.
- In the frontend JavaScript (`blocklist.js` and `dashboard.js`), a clear security alert dialog detailing the target IP, direction, protocol, and port is presented before sending `confirm_real_block: true`.

### 4.2 Autonomous Real Firewall Blocking Disabled
- In `core/packet_simulator.py`, the autonomous defense logic was audited and strictly confined:
  - All automated threat blocks are hardcoded to `mode="simulation"`.
  - Rule identifiers are prefixed with `NETSHIELD_SIM_AUTO_`.
  - Under no scenario does the background traffic simulator invoke `netsh` or call real firewall routines.

### 4.3 Protection of Management IP, Localhost & Subnets
- `FirewallManager.get_local_management_ips()` dynamically queries `socket.gethostbyname_ex(socket.gethostname())` to identify all network interface addresses assigned to the host.
- `is_ip_whitelisted()` validates target IPs against:
  1. `target_net.is_loopback` and `127.0.0.0/8` network block.
  2. IPv6 loopback `::1` and IPv4 default route `0.0.0.0`.
  3. Dynamic local management IPs.
  4. Database whitelist entries using `target_net.overlaps(wl_net)` so that blocking wide subnets (e.g. `0.0.0.0/0`) that contain whitelisted IPs is safely prevented.
- `routes/api_whitelist.py` rejects deletion of any whitelist entry marked as `category == "system"`.

### 4.4 Defense Against Arbitrary Rule Deletion & Command Injection
- `delete_real_firewall_rule(rule_name)` now strictly checks:
  ```python
  allowed_prefixes = (RULE_PREFIX_REAL, FIREWALL_RULE_PREFIX)
  if not any(rule_name.startswith(p) for p in allowed_prefixes):
      return False, f"Security Violation: Refusing to delete non-NetShield firewall rule '{rule_name}'."
  if not re.match(r"^[A-Za-z0-9_\-]+$", rule_name):
      return False, f"Invalid rule name characters in '{rule_name}'."
  ```
  Passing `"all"`, system rule names, or injection strings is blocked.
- Port arguments are validated with `sanitize_port()`: whitespace, newlines (`\n`, `\r`), semicolons, and non-numeric characters are rejected.
- Protocol arguments are validated against an allowlist: `['TCP', 'UDP', 'ICMPV4', 'ICMPV6', 'ANY']`.
- All subprocess commands are executed with `shell=False` and argument token lists.

### 4.5 Local-Only Binding & Request Hardening
- Server configuration was updated to `DEBUG_MODE = False`.
- Added middleware in `app.py`:
  - **Remote Address Check:** Rejects requests where `remote_addr not in ('127.0.0.1', '::1', 'localhost')` with `403 Forbidden`.
  - **Host Header Check:** Rejects requests with unexpected `Host` headers with `400 Bad Request` (mitigating DNS rebinding).
  - **CSRF Defense:** Rejects state-mutating requests (`POST`, `PUT`, `DELETE`) with unauthorized `Origin` or `Referer` headers with `403 Forbidden`.
  - **Security Headers:** Added `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `X-XSS-Protection: 1; mode=block`, and Content Security Policy.

### 4.6 Windows Defender Firewall Profile Safety
- Audited all subprocess commands in `core/real_firewall.py`:
  - `netsh advfirewall show allprofiles state` (Read-only status)
  - `netsh advfirewall firewall add rule ...` (Rule addition)
  - `netsh advfirewall firewall delete rule ...` (Rule deletion)
  - `netsh advfirewall firewall show rule ...` (Rule listing)
- **Confirmed:** There is no command or code path that disables or degrades Windows Defender Firewall profiles (`set allprofiles state off` is completely absent).

---

## 5. Tests Performed & Empirical Results

All tests were executed on the codebase using the automated test suite (`tests/test_core_security.py`).

```
=== TEST EXECUTION LOG ===
test_01_database_tables_and_persistence ... ok
test_02_ip_validation_valid_formats ... ok
test_03_ip_validation_rejects_injections_and_invalid ... ok
test_04_sanitize_port ... ok
test_05_sanitize_protocol ... ok
test_06_prevent_arbitrary_firewall_rule_deletion ... ok
test_07_whitelist_prevents_loopback_and_dns_blocking ... ok
test_08_dynamic_local_management_ip_protection ... ok
test_09_simulation_mode_zero_os_impact ... ok
test_10_real_firewall_requires_explicit_confirmation ... ok
test_11_simulator_auto_defense_strictly_simulation ... ok
test_12_system_whitelist_entries_exist ... ok

Ran 12 tests in 0.067s
OK - All 12 test assertions passed successfully.
```

### Detailed Test Coverage Matrix

| Test ID | Test Objective | Tested Condition | Result |
|---|---|---|---|
| `test_01` | Database Schema & Persistence | Verified all 6 SQLite tables exist and default settings persist. | **PASSED** |
| `test_02` | IP Validation (IPv4, IPv6, CIDR) | Tested `192.168.1.1`, `10.0.0.0/24`, `2001:db8::1`, `2001:db8::/32`. | **PASSED** |
| `test_03` | IP Injection Rejection | Tested metacharacters (`;`, `\|`, `&`, `\n`), SQL fragments, and invalid IPs. | **PASSED** |
| `test_04` | Port Sanitization | Verified valid ports (`80`, `443`, `80-90`) and rejected whitespace/newlines/injections. | **PASSED** |
| `test_05` | Protocol Allowlist | Verified valid protocols (`TCP`, `UDP`, `ANY`) and rejected invalid/injected strings. | **PASSED** |
| `test_06` | NetShield-Only Rule Deletion | Tested rule deletion with `all`, `Core Networking`, and arbitrary rule names. All rejected. | **PASSED** |
| `test_07` | Whitelist Loopback & DNS | Verified `127.0.0.1`, `127.0.0.5`, `127.0.0.0/8`, `::1`, `8.8.8.8`, `1.1.1.1` cannot be blocked. | **PASSED** |
| `test_08` | Dynamic Local Management IPs | Verified dynamic host interface discovery protects active network interfaces. | **PASSED** |
| `test_09` | Simulation Zero-OS Impact | Verified simulation block creates internal SQLite record only; no system changes. | **PASSED** |
| `test_10` | Real Mode Explicit Confirmation | Verified blocking in Real mode without `confirm_real=True` is rejected. | **PASSED** |
| `test_11` | Simulator Auto-Defense Isolation | Verified background packet simulator only generates simulation rules (`NETSHIELD_SIM_AUTO_`). | **PASSED** |
| `test_12` | System Whitelist Protection | Verified system whitelist entries exist and are protected against deletion. | **PASSED** |

---

## 6. Remaining Risks & Operational Considerations

1. **Windows Administrator Elevation in Real Mode:**
   - In Real Firewall Mode, the application must run with elevated privileges to interact with Windows Defender Firewall via `netsh`. When elevated, the Python process runs in an administrative context. Running the web server locally (`127.0.0.1` only) with CSRF and Host header checks mitigates network exposure, but standard Windows security guidelines recommend keeping the server bound strictly to localhost and terminating it when firewall management operations are concluded.
2. **Dynamic Host IP Changes:**
   - If the host machine changes its network adapter configuration or obtains a new DHCP address while NetShield is running, the host IP discovery cache should be refreshed by restarting the service or synchronizing rules to guarantee continuous protection of the new management IP.
3. **Third-Party Firewall Software:**
   - NetShield integrates directly with the native **Windows Defender Firewall** (`netsh advfirewall`). If third-party endpoint protection suites (e.g., third-party firewalls that disable Windows Defender Firewall) are active on the host machine, rules will apply to Windows Defender Firewall but may be superseded by the third-party firewall engine.

---

## 7. Conclusion

The NetShield codebase has been hardened against command injection, unintended rule deletion, self-containment, cross-origin request abuse, and accidental real firewall rule creation. Simulation mode guarantees zero OS footprint, and Real Firewall Mode enforces explicit user authorization before applying any changes to Windows Defender Firewall.

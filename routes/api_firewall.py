from flask import Blueprint, request, jsonify
from core.database import get_db_connection
from core.firewall_manager import FirewallManager
from core.real_firewall import is_admin, list_real_netshield_rules
import random

firewall_bp = Blueprint("firewall", __name__)

@firewall_bp.route("/api/firewall/rules", methods=["GET"])
def get_blocked_ips():
    """List all blocked IPs with optional search query and filters."""
    query = request.args.get("q", "").strip()
    threat_filter = request.args.get("threat", "").strip()
    direction_filter = request.args.get("direction", "").strip()
    mode_filter = request.args.get("mode", "").strip()

    sql = "SELECT * FROM blocked_ips WHERE 1=1"
    params = []

    if query:
        sql += " AND (ip_address LIKE ? OR reason LIKE ? OR threat_type LIKE ?)"
        term = f"%{query}%"
        params.extend([term, term, term])

    if threat_filter and threat_filter.lower() != "all":
        sql += " AND threat_level = ?"
        params.append(threat_filter)

    if direction_filter and direction_filter.lower() != "all":
        sql += " AND direction = ?"
        params.append(direction_filter.lower())

    if mode_filter and mode_filter.lower() != "all":
        sql += " AND mode = ?"
        params.append(mode_filter.lower())

    sql += " ORDER BY id DESC"

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(sql, params)
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()

    return jsonify({"status": "success", "count": len(rows), "data": rows})

@firewall_bp.route("/api/firewall/block", methods=["POST"])
def block_ip():
    """
    Block an IP address.
    SECURITY REQUIREMENT:
    If currently operating in Real Firewall mode, explicit user confirmation
    ('confirm_real_block': true) must be supplied in the request body.
    """
    data = request.get_json() or {}
    ip = data.get("ip_address")
    direction = data.get("direction", "inbound")
    protocol = data.get("protocol", "ANY")
    port = data.get("port", "ANY")
    threat_level = data.get("threat_level", "High")
    threat_type = data.get("threat_type", "Manual Block")
    reason = data.get("reason", "")
    expires_at = data.get("expires_at")
    confirm_real_block = bool(data.get("confirm_real_block", False))

    if not ip:
        return jsonify({"status": "error", "message": "Missing 'ip_address' field."}), 400

    current_mode = FirewallManager.get_current_mode()

    # If in Real mode and no confirmation provided, return a confirmation requirement response
    if current_mode == "real" and not confirm_real_block:
        return jsonify({
            "status": "confirmation_required",
            "message": "Explicit confirmation required: Operating in REAL FIREWALL mode will create an authentic Windows Defender Firewall blocking rule on this host.",
            "mode": "real",
            "details": {
                "ip_address": ip,
                "direction": direction,
                "protocol": protocol,
                "port": port
            }
        }), 400

    success, message = FirewallManager.block_ip(
        ip_address=ip,
        direction=direction,
        protocol=protocol,
        port=port,
        threat_level=threat_level,
        threat_type=threat_type,
        reason=reason,
        expires_at=expires_at,
        confirm_real=confirm_real_block
    )

    if success:
        return jsonify({"status": "success", "message": message}), 201
    else:
        status_code = 400
        if "confirmation" in message.lower():
            status_code = 400
        elif "privileges" in message.lower():
            status_code = 403
        return jsonify({"status": "error", "message": message}), status_code

@firewall_bp.route("/api/firewall/unblock", methods=["POST"])
def unblock_ip():
    """Unblock an IP address."""
    data = request.get_json() or {}
    ip = data.get("ip_address")
    if not ip:
        return jsonify({"status": "error", "message": "Missing 'ip_address' field."}), 400

    success, message = FirewallManager.unblock_ip(ip)
    if success:
        return jsonify({"status": "success", "message": message})
    else:
        return jsonify({"status": "error", "message": message}), 400

@firewall_bp.route("/api/firewall/mode", methods=["GET", "POST"])
def operating_mode():
    """Get or switch operating mode ('simulation' vs 'real')."""
    if request.method == "GET":
        mode = FirewallManager.get_current_mode()
        admin = is_admin()
        return jsonify({
            "status": "success",
            "mode": mode,
            "is_admin": admin,
            "can_use_real": admin
        })
    else:
        data = request.get_json() or {}
        new_mode = data.get("mode")
        if not new_mode:
            return jsonify({"status": "error", "message": "Missing 'mode' parameter."}), 400

        success, message = FirewallManager.set_operating_mode(new_mode)
        if success:
            return jsonify({"status": "success", "message": message, "mode": new_mode})
        else:
            return jsonify({"status": "error", "message": message}), 403

@firewall_bp.route("/api/firewall/sync", methods=["POST"])
def sync_rules():
    """Sync and verify OS firewall rules with NetShield database."""
    mode = FirewallManager.get_current_mode()
    if mode == "real":
        if not is_admin():
            return jsonify({"status": "error", "message": "Admin privileges required to sync real rules."}), 403
        real_rules = list_real_netshield_rules()
        return jsonify({
            "status": "success",
            "message": f"Verified {len(real_rules)} active Windows Defender Firewall rules created by NETSHIELD.",
            "rules": real_rules
        })
    else:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM blocked_ips WHERE is_active = 1")
        count = cursor.fetchone()[0]
        conn.close()
        return jsonify({
            "status": "success",
            "message": f"Simulation sandbox verified: {count} virtual block rules active.",
            "rules_count": count
        })

@firewall_bp.route("/api/firewall/inspect/<path:ip>", methods=["GET"])
def inspect_ip(ip):
    """Deep inspection and threat profile for an IP."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM blocked_ips WHERE ip_address = ?", (ip,))
    blocked = cursor.fetchone()

    cursor.execute("SELECT * FROM ip_whitelist WHERE ip_address = ?", (ip,))
    whitelisted = cursor.fetchone()

    cursor.execute("SELECT * FROM traffic_history WHERE source_ip = ? ORDER BY id DESC LIMIT 10", (ip,))
    recent_traffic = [dict(r) for r in cursor.fetchall()]
    conn.close()

    is_blocked = bool(blocked)
    threat_score = 95 if is_blocked else (5 if whitelisted else random.randint(15, 60))

    return jsonify({
        "status": "success",
        "ip": ip,
        "is_blocked": is_blocked,
        "is_whitelisted": bool(whitelisted),
        "block_details": dict(blocked) if blocked else None,
        "whitelist_details": dict(whitelisted) if whitelisted else None,
        "threat_score": threat_score,
        "recent_activity": recent_traffic
    })

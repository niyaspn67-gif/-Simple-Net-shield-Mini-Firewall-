from flask import Blueprint, request, jsonify
from core.database import get_db_connection
from core.firewall_manager import FirewallManager

whitelist_bp = Blueprint("whitelist", __name__)

@whitelist_bp.route("/api/whitelist", methods=["GET"])
def get_whitelist():
    """List all whitelisted IPs."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM ip_whitelist ORDER BY id ASC")
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return jsonify({"status": "success", "count": len(rows), "data": rows})

@whitelist_bp.route("/api/whitelist/add", methods=["POST"])
def add_whitelist():
    """Add a new IP address to the protected whitelist."""
    data = request.get_json() or {}
    ip = data.get("ip_address")
    description = data.get("description", "User defined whitelist entry")
    category = data.get("category", "custom")

    valid, clean_ip = FirewallManager.validate_ip(ip)
    if not valid:
        return jsonify({"status": "error", "message": clean_ip}), 400

    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute("""
            INSERT INTO ip_whitelist (ip_address, description, category)
            VALUES (?, ?, ?)
        """, (clean_ip, description, category))
        conn.commit()
        conn.close()
        return jsonify({"status": "success", "message": f"IP '{clean_ip}' added to whitelist."}), 201
    except Exception as e:
        conn.close()
        return jsonify({"status": "error", "message": f"Could not add IP to whitelist: {e}"}), 400

@whitelist_bp.route("/api/whitelist/remove/<int:item_id>", methods=["DELETE"])
def remove_whitelist(item_id):
    """
    Remove an IP address from the whitelist.
    SAFETY CHECK: System critical entries cannot be deleted.
    """
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, ip_address, category FROM ip_whitelist WHERE id = ?", (item_id,))
    entry = cursor.fetchone()

    if not entry:
        conn.close()
        return jsonify({"status": "error", "message": "Whitelist entry not found."}), 404

    if entry["category"] == "system":
        conn.close()
        return jsonify({
            "status": "error",
            "message": f"Security restriction: System whitelist entry '{entry['ip_address']}' is protected and cannot be deleted."
        }), 403

    cursor.execute("DELETE FROM ip_whitelist WHERE id = ?", (item_id,))
    conn.commit()
    conn.close()
    return jsonify({"status": "success", "message": f"Whitelist entry '{entry['ip_address']}' removed."})

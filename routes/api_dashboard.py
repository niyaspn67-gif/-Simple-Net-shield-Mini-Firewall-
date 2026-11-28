from flask import Blueprint, jsonify
from core.database import get_db_connection
from core.firewall_manager import FirewallManager

dashboard_bp = Blueprint("dashboard", __name__)

@dashboard_bp.route("/api/dashboard/stats", methods=["GET"])
def get_dashboard_stats():
    """Retrieve cybersecurity dashboard counters, distributions, and alerts."""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        # 1. Total Active Blocked IPs
        cursor.execute("SELECT COUNT(*) FROM blocked_ips WHERE is_active = 1")
        total_blocked = cursor.fetchone()[0]

        # 2. Total Packet Interceptions / Drops
        cursor.execute("SELECT COALESCE(SUM(block_count), 0) FROM blocked_ips")
        total_drops = cursor.fetchone()[0]

        # 3. Critical Threats Count
        cursor.execute("SELECT COUNT(*) FROM blocked_ips WHERE threat_level = 'Critical' AND is_active = 1")
        critical_threats = cursor.fetchone()[0]

        # 4. Total Security Events
        cursor.execute("SELECT COUNT(*) FROM security_logs")
        total_events = cursor.fetchone()[0]

        # 5. Threat Severity Distribution
        cursor.execute("""
            SELECT threat_level, COUNT(*) as count 
            FROM blocked_ips 
            WHERE is_active = 1 
            GROUP BY threat_level
        """)
        severity_dist = {row["threat_level"]: row["count"] for row in cursor.fetchall()}

        # 6. Threat Type / Attack Vector Distribution
        cursor.execute("""
            SELECT threat_type, COUNT(*) as count 
            FROM blocked_ips 
            WHERE is_active = 1 
            GROUP BY threat_type
            ORDER BY count DESC LIMIT 5
        """)
        attack_vectors = [{"type": row["threat_type"], "count": row["count"]} for row in cursor.fetchall()]

        # 7. Direction Distribution (Inbound vs Outbound vs Both)
        cursor.execute("""
            SELECT direction, COUNT(*) as count 
            FROM blocked_ips 
            WHERE is_active = 1 
            GROUP BY direction
        """)
        direction_dist = {row["direction"]: row["count"] for row in cursor.fetchall()}

        # 8. Recent 5 Alerts
        cursor.execute("""
            SELECT id, timestamp, action, severity, source_ip, details, mode
            FROM security_logs 
            ORDER BY id DESC LIMIT 6
        """)
        recent_alerts = [dict(row) for row in cursor.fetchall()]

        conn.close()

        # Firewall Health
        health = FirewallManager.get_firewall_health()

        return jsonify({
            "status": "success",
            "data": {
                "total_blocked_ips": total_blocked,
                "total_packet_drops": total_drops,
                "critical_threats": critical_threats,
                "total_events": total_events,
                "severity_distribution": severity_dist,
                "attack_vectors": attack_vectors,
                "direction_distribution": direction_dist,
                "recent_alerts": recent_alerts,
                "firewall_health": health
            }
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

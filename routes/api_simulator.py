from flask import Blueprint, request, jsonify
from core.packet_simulator import packet_simulator
from core.database import get_db_connection
from core.firewall_manager import FirewallManager

simulator_bp = Blueprint("simulator", __name__)

@simulator_bp.route("/api/simulator/status", methods=["GET"])
def simulator_status():
    """Check packet simulation running state."""
    return jsonify({
        "status": "success",
        "is_running": packet_simulator.is_running()
    })

@simulator_bp.route("/api/simulator/toggle", methods=["POST"])
def toggle_simulator():
    """Start or stop automated network traffic simulation."""
    data = request.get_json() or {}
    enable = data.get("enable")

    if enable is None:
        if packet_simulator.is_running():
            packet_simulator.stop()
        else:
            packet_simulator.start()
    elif enable:
        packet_simulator.start()
    else:
        packet_simulator.stop()

    return jsonify({
        "status": "success",
        "is_running": packet_simulator.is_running(),
        "message": f"Simulation traffic generator is now {'RUNNING' if packet_simulator.is_running() else 'STOPPED'}."
    })

@simulator_bp.route("/api/simulator/packet", methods=["POST"])
def fire_test_packet():
    """Manually generate a simulated network packet or trigger attack scenario."""
    packet = packet_simulator.generate_single_packet()
    return jsonify({"status": "success", "packet": packet})

@simulator_bp.route("/api/simulator/stream", methods=["GET"])
def get_traffic_stream():
    """Fetch the latest simulated network packets."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM traffic_history ORDER BY id DESC LIMIT 25")
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return jsonify({"status": "success", "data": rows})

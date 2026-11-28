from flask import Blueprint, request, jsonify, Response
from core.database import get_db_connection
from core.logger import log_security_event
import csv
import io
import json

logs_bp = Blueprint("logs", __name__)

@logs_bp.route("/api/logs", methods=["GET"])
def get_logs():
    """Retrieve security audit logs with search, severity filter, action filter, and pagination."""
    search = request.args.get("q", "").strip()
    severity = request.args.get("severity", "").strip()
    action = request.args.get("action", "").strip()
    limit = int(request.args.get("limit", 100))
    offset = int(request.args.get("offset", 0))

    sql = "SELECT * FROM security_logs WHERE 1=1"
    params = []

    if search:
        sql += " AND (source_ip LIKE ? OR destination_ip LIKE ? OR details LIKE ?)"
        term = f"%{search}%"
        params.extend([term, term, term])

    if severity and severity.lower() != "all":
        sql += " AND severity = ?"
        params.append(severity.upper())

    if action and action.lower() != "all":
        sql += " AND action = ?"
        params.append(action.upper())

    sql += " ORDER BY id DESC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(sql, params)
    rows = [dict(row) for row in cursor.fetchall()]

    # Get total count for pagination
    cursor.execute("SELECT COUNT(*) FROM security_logs")
    total_count = cursor.fetchone()[0]
    conn.close()

    return jsonify({
        "status": "success",
        "total": total_count,
        "returned": len(rows),
        "data": rows
    })

@logs_bp.route("/api/logs/clear", methods=["POST"])
def clear_logs():
    """Purge security logs with an audit log record of the action."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM security_logs")
    conn.commit()
    conn.close()

    log_security_event(
        action="LOGS_PURGED",
        severity="WARNING",
        details="Security audit log archive was cleared by administrator.",
        mode="system"
    )

    return jsonify({"status": "success", "message": "Security audit logs cleared successfully."})

@logs_bp.route("/api/logs/export", methods=["GET"])
def export_logs():
    """Export security logs in CSV or JSON format."""
    export_format = request.args.get("format", "csv").lower()

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM security_logs ORDER BY id DESC")
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()

    if export_format == "json":
        return Response(
            json.dumps(rows, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment;filename=netshield_security_logs.json"}
        )
    else:
        # CSV Export
        output = io.StringIO()
        fieldnames = ["id", "timestamp", "action", "severity", "source_ip", "destination_ip", "port", "protocol", "details", "mode"]
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        for r in rows:
            writer.writerow(r)

        return Response(
            output.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment;filename=netshield_security_logs.csv"}
        )

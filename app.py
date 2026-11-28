import os
import sys
from urllib.parse import urlparse
from flask import Flask, render_template, send_from_directory, jsonify, request, abort
from config import (
    APP_NAME, APP_VERSION, SERVER_HOST, SERVER_PORT, 
    DEBUG_MODE, SECRET_KEY, ALLOWED_HOSTS
)
from core.database import init_database
from core.packet_simulator import packet_simulator
from routes.api_dashboard import dashboard_bp
from routes.api_firewall import firewall_bp
from routes.api_logs import logs_bp
from routes.api_simulator import simulator_bp
from routes.api_whitelist import whitelist_bp

def create_app():
    app = Flask(__name__, static_folder="static", template_folder="templates")
    app.config["SECRET_KEY"] = SECRET_KEY

    # Initialize SQLite database schema
    init_database()

    # Register Blueprints
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(firewall_bp)
    app.register_blueprint(logs_bp)
    app.register_blueprint(simulator_bp)
    app.register_blueprint(whitelist_bp)

    # =========================================================================
    # SECURITY MIDDLEWARE & LOCAL ACCESS HARDENING
    # =========================================================================

    @app.before_request
    def security_checks():
        # 1. Enforce local-only client IP (Prevent external network device access)
        client_ip = request.remote_addr
        if client_ip not in ("127.0.0.1", "::1", "localhost", None):
            return jsonify({
                "status": "error",
                "message": "Access Denied: NetShield is restricted to local loopback access only."
            }), 403

        # 2. Host Header Validation (DNS Rebinding Attack Prevention)
        host = request.host.lower()
        if host not in [h.lower() for h in ALLOWED_HOSTS]:
            return jsonify({
                "status": "error",
                "message": f"Invalid Host Header: '{request.host}'."
            }), 400

        # 3. CSRF Protection for state-mutating requests (POST, PUT, DELETE)
        if request.method in ("POST", "PUT", "DELETE", "PATCH"):
            origin = request.headers.get("Origin")
            referer = request.headers.get("Referer")

            if origin:
                parsed_origin = urlparse(origin)
                origin_host = parsed_origin.netloc.lower()
                if origin_host not in [h.lower() for h in ALLOWED_HOSTS]:
                    return jsonify({
                        "status": "error",
                        "message": f"Cross-Origin Request Blocked: Origin '{origin}' is not authorized."
                    }), 403

            if referer:
                parsed_ref = urlparse(referer)
                ref_host = parsed_ref.netloc.lower()
                if ref_host not in [h.lower() for h in ALLOWED_HOSTS]:
                    return jsonify({
                        "status": "error",
                        "message": f"Cross-Site Request Blocked: Referer '{referer}' is not authorized."
                    }), 403

    @app.after_request
    def set_security_headers(response):
        """Add modern browser security defense headers."""
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "connect-src 'self';"
        )
        return response

    @app.route("/")
    def index():
        return render_template("index.html", app_name=APP_NAME, app_version=APP_VERSION)

    @app.errorhandler(404)
    def not_found(e):
        return jsonify({"status": "error", "message": "Resource not found."}), 404

    @app.errorhandler(500)
    def internal_error(e):
        return jsonify({"status": "error", "message": "Internal server error occurred."}), 500

    return app

if __name__ == "__main__":
    app = create_app()
    
    # Auto-start packet simulator for live interactive experience (Strictly Simulation)
    packet_simulator.start()

    print("=" * 65)
    print(f"  {APP_NAME} v{APP_VERSION} - Mini Firewall & IP Blocking System")
    print(f"  Security Mode: Local-Only Hardened Binding (127.0.0.1)")
    print(f"  Running on: http://{SERVER_HOST}:{SERVER_PORT}")
    print("=" * 65)

    try:
        app.run(host=SERVER_HOST, port=SERVER_PORT, debug=DEBUG_MODE, use_reloader=False)
    finally:
        packet_simulator.stop()

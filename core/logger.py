from datetime import datetime
from core.database import get_db_connection

def log_security_event(action, severity="INFO", source_ip=None, destination_ip=None, 
                       port=None, protocol=None, details="", mode="simulation"):
    """
    Log a structured cybersecurity audit event to SQLite database.
    
    Actions:
      - BLOCK_IP, UNBLOCK_IP, MODE_CHANGE, THREAT_DETECTED, 
        RULE_SYNC, PACKET_DROP, SYSTEM_START, ERROR
    Severities:
      - INFO, WARNING, ALERT, CRITICAL
    """
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO security_logs 
            (action, severity, source_ip, destination_ip, port, protocol, details, mode)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (action, severity.upper(), source_ip, destination_ip, str(port) if port else None, 
              protocol, details, mode))
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        print(f"[LOGGER ERROR] Failed to record log: {e}")
        return False

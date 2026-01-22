# backend/audit/event_types.py

class EventType:
    """
    Central registry for all security & system events
    Used for:
    - Auditing
    - Alerting
    - Compliance
    """

    # =========================
    # Authentication
    # =========================
    LOGIN_SUCCESS = "LOGIN_SUCCESS"
    LOGIN_FAILURE = "LOGIN_FAILURE"
    LOGOUT = "LOGOUT"
    TOKEN_REFRESH = "TOKEN_REFRESH"
    TOKEN_REVOKED = "TOKEN_REVOKED"

    # =========================
    # Authorization
    # =========================
    ACCESS_ALLOWED = "ACCESS_ALLOWED"
    ACCESS_DENIED = "ACCESS_DENIED"
    ACCESS_MFA_REQUIRED = "ACCESS_MFA_REQUIRED"

    # =========================
    # Device Security
    # =========================
    DEVICE_REGISTERED = "DEVICE_REGISTERED"
    DEVICE_TRUSTED = "DEVICE_TRUSTED"
    DEVICE_REVOKED = "DEVICE_REVOKED"
    DEVICE_BLOCKED = "DEVICE_BLOCKED"

    # =========================
    # Anomalies & Threats
    # =========================
    ANOMALY_DETECTED = "ANOMALY_DETECTED"
    BRUTE_FORCE_DETECTED = "BRUTE_FORCE_DETECTED"
    GEO_ANOMALY = "GEO_ANOMALY"
    IMPOSSIBLE_TRAVEL = "IMPOSSIBLE_TRAVEL"

    # =========================
    # Admin Actions
    # =========================
    USER_CREATED = "USER_CREATED"
    USER_DISABLED = "USER_DISABLED"
    ROLE_CHANGED = "ROLE_CHANGED"
    POLICY_CREATED = "POLICY_CREATED"
    POLICY_UPDATED = "POLICY_UPDATED"
    POLICY_DELETED = "POLICY_DELETED"

    # =========================
    # System
    # =========================
    SYSTEM_START = "SYSTEM_START"
    SYSTEM_ERROR = "SYSTEM_ERROR"
    CONFIG_CHANGED = "CONFIG_CHANGED"

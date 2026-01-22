# backend/log/formatter.py
"""Log formatting utilities."""

from datetime import datetime
from typing import Dict, Any
import json


class LogFormatter:
    """Format logs for storage and display."""
    
    @staticmethod
    def format_audit_log(
        action: str,
        resource: str,
        status: str,
        user_id: int = None,
        ip_address: str = None,
        user_agent: str = None,
        additional_data: Dict[str, Any] = None,
    ) -> str:
        """
        Format audit log entry as JSON string.
        
        Args:
            action: Action performed
            resource: Resource affected
            status: Result status
            user_id: User ID
            ip_address: Client IP
            user_agent: Client user agent
            additional_data: Extra data
        
        Returns:
            JSON formatted log string
        """
        log_entry = {
            "timestamp": datetime.utcnow().isoformat(),
            "action": action,
            "resource": resource,
            "status": status,
            "user_id": user_id,
            "ip_address": ip_address,
            "user_agent": user_agent,
        }
        
        if additional_data:
            log_entry.update(additional_data)
        
        return json.dumps(log_entry)
    
    @staticmethod
    def format_security_alert(
        alert_type: str,
        severity: str,
        message: str,
        user_id: int = None,
        context: Dict[str, Any] = None,
    ) -> str:
        """
        Format security alert as JSON.
        
        Args:
            alert_type: Type of alert
            severity: Severity level
            message: Alert message
            user_id: Affected user
            context: Additional context
        
        Returns:
            JSON formatted alert string
        """
        alert = {
            "timestamp": datetime.utcnow().isoformat(),
            "alert_type": alert_type,
            "severity": severity,
            "message": message,
            "user_id": user_id,
        }
        
        if context:
            alert["context"] = context
        
        return json.dumps(alert)

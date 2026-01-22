# backend/security/behavior_analysis.py
"""User behavior analysis for anomaly detection."""

from typing import Optional
from datetime import datetime, timedelta
from database import db, AuditLog, User


class BehaviorAnalyzer:
    """Analyze user behavior patterns for anomalies."""
    
    @staticmethod
    def get_typical_login_hours(user_id: int) -> list:
        """
        Get typical login hours for a user based on historical data.
        
        Args:
            user_id: User ID
        
        Returns:
            List of typical hours (0-23)
        """
        # Look at logins from past 30 days
        thirty_days_ago = datetime.utcnow() - timedelta(days=30)
        
        logins = AuditLog.query.filter(
            AuditLog.user_id == user_id,
            AuditLog.action == "LOGIN",
            AuditLog.status == "SUCCESS",
            AuditLog.timestamp >= thirty_days_ago,
        ).all()
        
        if not logins:
            # Default to office hours if no history
            return [8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18]
        
        hours = {}
        for log in logins:
            hour = log.timestamp.hour
            hours[hour] = hours.get(hour, 0) + 1
        
        # Get hours with at least 10% of logins
        total_logins = len(logins)
        threshold = max(1, int(total_logins * 0.1))
        
        return sorted([h for h, count in hours.items() if count >= threshold])
    
    @staticmethod
    def get_typical_ip_addresses(user_id: int, limit: int = 5) -> list:
        """
        Get typical IP addresses for a user.
        
        Args:
            user_id: User ID
            limit: Maximum number of IPs to return
        
        Returns:
            List of IP addresses
        """
        thirty_days_ago = datetime.utcnow() - timedelta(days=30)
        
        ips = db.session.query(
            AuditLog.ip_address,
            db.func.count(AuditLog.id).label('count')
        ).filter(
            AuditLog.user_id == user_id,
            AuditLog.ip_address.isnot(None),
            AuditLog.timestamp >= thirty_days_ago,
        ).group_by(
            AuditLog.ip_address
        ).order_by(
            db.func.count(AuditLog.id).desc()
        ).limit(limit).all()
        
        return [ip for ip, count in ips]
    
    @staticmethod
    def is_unusual_login_time(user_id: int, login_hour: int) -> bool:
        """
        Check if login is at an unusual hour for the user.
        
        Args:
            user_id: User ID
            login_hour: Hour of login (0-23)
        
        Returns:
            True if unusual
        """
        typical_hours = BehaviorAnalyzer.get_typical_login_hours(user_id)
        return login_hour not in typical_hours
    
    @staticmethod
    def is_unusual_ip(user_id: int, ip_address: str) -> bool:
        """
        Check if IP address is unusual for the user.
        
        Args:
            user_id: User ID
            ip_address: IP address to check
        
        Returns:
            True if unusual
        """
        typical_ips = BehaviorAnalyzer.get_typical_ip_addresses(user_id)
        return ip_address not in typical_ips
    
    @staticmethod
    def calculate_login_anomaly_score(
        user_id: int,
        ip_address: Optional[str],
        login_hour: int,
    ) -> int:
        """
        Calculate anomaly score for a login attempt.
        
        Args:
            user_id: User ID
            ip_address: IP address of login
            login_hour: Hour of login
        
        Returns:
            Anomaly score (0-100)
        """
        score = 0
        
        if BehaviorAnalyzer.is_unusual_login_time(user_id, login_hour):
            score += 25
        
        if ip_address and BehaviorAnalyzer.is_unusual_ip(user_id, ip_address):
            score += 35
        
        return min(100, score)

# backend/jobs/risk_recalc.py
"""Periodic risk recalculation job."""

from datetime import datetime, timedelta
from database import db, User, AnomalyEvent
from security.risk_engine import RiskEngine


class RiskRecalcJob:
    """Recalculate risk scores for active users."""
    
    @staticmethod
    def run(hours: int = 24):
        """
        Recalculate risk scores for users with activity in the past N hours.
        
        Args:
            hours: Look back period in hours
        """
        cutoff_time = datetime.utcnow() - timedelta(hours=hours)
        
        # Find active users
        from database import AuditLog
        active_user_ids = db.session.query(
            db.distinct(AuditLog.user_id)
        ).filter(
            AuditLog.timestamp >= cutoff_time,
            AuditLog.user_id.isnot(None),
        ).all()
        
        updated_count = 0
        
        for (user_id,) in active_user_ids:
            user = User.query.get(user_id)
            if not user:
                continue
            
            # Recalculate risk
            risk_score = RiskEngine.calculate_risk(
                user=user,
                ip_address=None,
                geo_location=None,
                device_trusted=False,
                timestamp=datetime.utcnow(),
            )
            
            # Store if significantly changed
            if risk_score >= 60:
                event = AnomalyEvent.create_event(
                    anomaly_type="periodic_risk_assessment",
                    risk_score=risk_score,
                    description=f"Periodic risk assessment: {risk_score}",
                    user_id=user_id,
                )
                updated_count += 1
        
        return {
            "job": "risk_recalc",
            "users_updated": updated_count,
            "timestamp": datetime.utcnow().isoformat(),
        }

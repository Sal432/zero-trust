
"""Risk event model for tracking security anomalies."""

from datetime import datetime
from database import db, AnomalyEvent as BaseAnomalyEvent


class RiskEvent(BaseAnomalyEvent):
    """Extended AnomalyEvent model with additional methods."""
    
    RISK_LEVELS = {
        "LOW": 20,
        "MEDIUM": 50,
        "HIGH": 80,
        "CRITICAL": 100,
    }
    
    def get_risk_level(self) -> str:
        """Get risk level based on score."""
        if self.risk_score >= self.RISK_LEVELS["CRITICAL"]:
            return "CRITICAL"
        elif self.risk_score >= self.RISK_LEVELS["HIGH"]:
            return "HIGH"
        elif self.risk_score >= self.RISK_LEVELS["MEDIUM"]:
            return "MEDIUM"
        else:
            return "LOW"
    
    def to_dict(self):
        """Convert risk event to dictionary representation."""
        return {
            "id": self.id,
            "user_id": self.user_id,
            "anomaly_type": self.anomaly_type,
            "risk_score": self.risk_score,
            "risk_level": self.get_risk_level(),
            "description": self.description,
            "detected_at": self.detected_at.isoformat() if self.detected_at else None,
        }
    
    @staticmethod
    def create_event(
        anomaly_type: str,
        risk_score: int,
        description: str,
        user_id: int = None,
    ) -> "RiskEvent":
        """
        Create and save a risk event.
        
        Args:
            anomaly_type: Type of anomaly detected
            risk_score: Risk score (0-100)
            description: Detailed description of the event
            user_id: ID of the affected user
        
        Returns:
            The created RiskEvent instance
        """
        event = RiskEvent(
            user_id=user_id,
            anomaly_type=anomaly_type,
            risk_score=max(0, min(100, risk_score)),  # Clamp between 0 and 100
            description=description,
            detected_at=datetime.utcnow(),
        )
        db.session.add(event)
        db.session.commit()
        return event

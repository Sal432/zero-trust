"""
Real Risk Engine Service
CRITICAL: This is where ACTUAL risk scores are calculated from REAL DATA
NOT fake, NOT hardcoded. Derived from database events and device state.
"""

from datetime import datetime, timedelta
from typing import Optional, Tuple, Dict, Any, List
try:
    from database import (
        get_risk_events_collection,
        get_device_collection,
        get_user_collection,
        get_access_requests_collection,
    )
except ImportError:
    from ..database import (
        get_risk_events_collection,
        get_device_collection,
        get_user_collection,
        get_access_requests_collection,
    )
from bson import ObjectId


class RealRiskEngine:
    """
    Production Risk Engine - calculates actual risk from real data
    
    Risk Score (0-100):
    - Derived from REAL events in database
    - Recalculated on every access request
    - Based on:
      * Recent failed logins (last 24h)
      * Device trust state (is device marked trusted)
      * Geo-location anomalies
      * Access pattern deviations
      * Policy violations
      * Time-based anomalies
    """
    
    RISK_WEIGHTS = {
        "failed_login": 15,           # Each failed login in last 24h
        "untrusted_device": 25,       # Device is not marked trusted
        "geo_anomaly": 20,            # New geography detected
        "policy_violation": 30,       # Attempted prohibited action
        "time_anomaly": 10,           # Access at unusual time
        "device_not_seen": 15,        # First time seeing this device
    }
    
    @staticmethod
    def calculate_real_risk_score(
        user_id: str, 
        device_id: Optional[str] = None,
        ip_address: Optional[str] = None,
    ) -> Tuple[float, str]:
        """
        REAL RISK CALCULATION - NOT SIMULATED
        
        Returns: (risk_score, risk_level)
        """
        risk_score = 0.0
        events = []
        
        # 1. FAILED LOGINS - from REAL audit log
        failed_logins = list(
            get_risk_events_collection().find({
                "user_id": user_id,
                "event_type": "login_failed",
                "timestamp": {"$gte": datetime.utcnow() - timedelta(hours=24)}
            })
        )
        failed_count = len(failed_logins)
        if failed_count > 0:
            risk_score += min(failed_count * RealRiskEngine.RISK_WEIGHTS["failed_login"], 50)
            events.append(f"Failed login attempts: {failed_count}")
        
        # 2. DEVICE TRUST - from REAL device state
        device_is_trusted = False
        if device_id:
            try:
                device = get_device_collection().find_one({
                    "_id": ObjectId(device_id),
                    "user_id": user_id
                })
                if device:
                    device_is_trusted = device.get("is_trusted", False)
                else:
                    # Device not found for this user = new device = higher risk
                    risk_score += RealRiskEngine.RISK_WEIGHTS["device_not_seen"]
                    events.append("New or unregistered device")
            except:
                pass
        
        if not device_is_trusted:
            risk_score += RealRiskEngine.RISK_WEIGHTS["untrusted_device"]
            events.append("Device not marked trusted")
        
        # 3. GEO ANOMALY - detect location changes
        geo_risk = RealRiskEngine._calculate_geo_anomaly(user_id, ip_address)
        if geo_risk > 0:
            risk_score += geo_risk
            events.append("Potential geo-location anomaly")
        
        # 4. POLICY VIOLATIONS - track denials
        recent_denials = list(
            get_access_requests_collection().find({
                "user_id": user_id,
                "decision": "DENY",
                "created_at": {"$gte": datetime.utcnow() - timedelta(hours=72)}
            }).limit(10)
        )
        if len(recent_denials) >= 3:
            risk_score += RealRiskEngine.RISK_WEIGHTS["policy_violation"]
            events.append(f"Multiple policy violations ({len(recent_denials)} denials)")
        
        # 5. TIME ANOMALY - unusual access times
        current_hour = datetime.utcnow().hour
        if current_hour >= 22 or current_hour <= 5:  # Outside business hours
            # Check if user usually accesses during this time
            historical_accesses = list(
                get_access_requests_collection().find({
                    "user_id": user_id,
                    "created_at": {"$gte": datetime.utcnow() - timedelta(days=30)}
                })
            )
            unusual_hours = sum(
                1 for a in historical_accesses 
                if a["created_at"].hour >= 22 or a["created_at"].hour <= 5
            )
            if len(historical_accesses) > 0 and unusual_hours < len(historical_accesses) * 0.1:
                # Less than 10% of accesses in unusual hours = anomaly
                risk_score += RealRiskEngine.RISK_WEIGHTS["time_anomaly"]
                events.append("Access during unusual hours")
        
        # 6. RECENT POLICY VIOLATIONS - from access_requests
        recent_critical_events = list(
            get_risk_events_collection().find({
                "user_id": user_id,
                "severity": "critical",
                "timestamp": {"$gte": datetime.utcnow() - timedelta(hours=24)}
            })
        )
        if recent_critical_events:
            risk_score += 20
            events.append(f"Recent security events ({len(recent_critical_events)})")
        
        # Normalize to 0-100
        risk_score = min(100, max(0, risk_score))
        
        # Determine risk level
        if risk_score >= 80:
            risk_level = "CRITICAL"
        elif risk_score >= 60:
            risk_level = "HIGH"
        elif risk_score >= 40:
            risk_level = "MEDIUM"
        elif risk_score >= 20:
            risk_level = "LOW"
        else:
            risk_level = "MINIMAL"
        
        return risk_score, risk_level, events
    
    @staticmethod
    def calculate_trust_score(risk_score: float) -> float:
        """Calculate trust score (inverse of risk)"""
        return 100 - risk_score
    
    @staticmethod
    def _calculate_geo_anomaly(user_id: str, current_ip: Optional[str]) -> float:
        """
        Detect geo-location anomalies
        Returns additional risk to add
        """
        if not current_ip:
            return 0.0
        
        # Get last access location
        last_access = list(
            get_access_requests_collection()
            .find({"user_id": user_id})
            .sort("created_at", -1)
            .limit(1)
        )
        
        if not last_access:
            return 0.0  # First access, no anomaly
        
        last_ip = last_access[0].get("ip_address")
        if last_ip and last_ip != current_ip:
            # IP changed - would need geolocation service for real detection
            # For now, flag as potential anomaly
            return RealRiskEngine.RISK_WEIGHTS["geo_anomaly"]
        
        return 0.0
    
    @staticmethod
    def record_risk_event(
        user_id: str,
        event_type: str,
        severity: str,
        description: str,
        ip_address: str,
        device_id: Optional[str] = None,
        resource: Optional[str] = None,
        action: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> str:
        """
        REAL EVENT RECORDING - persists to database
        Every security event is recorded and factored into future risk calculations
        """
        event_doc = {
            "user_id": user_id,
            "event_type": event_type,
            "severity": severity,
            "description": description,
            "ip_address": ip_address,
            "device_id": device_id,
            "resource": resource,
            "action": action,
            "details": details or {},
            "timestamp": datetime.utcnow(),
            "created_at": datetime.utcnow(),
        }
        
        result = get_risk_events_collection().insert_one(event_doc)
        return str(result.inserted_id)
    
    @staticmethod
    def get_user_risk_summary(user_id: str) -> Dict[str, Any]:
        """Get comprehensive risk summary for dashboard"""
        risk_score, risk_level, events = RealRiskEngine.calculate_real_risk_score(user_id)
        trust_score = RealRiskEngine.calculate_trust_score(risk_score)
        
        # Count critical events (last 7 days)
        critical_events = get_risk_events_collection().count_documents({
            "user_id": user_id,
            "severity": "critical",
            "timestamp": {"$gte": datetime.utcnow() - timedelta(days=7)}
        })
        
        # Count total devices
        total_devices = get_device_collection().count_documents({"user_id": user_id})
        
        # Count trusted devices
        trusted_devices = get_device_collection().count_documents({
            "user_id": user_id,
            "is_trusted": True
        })
        
        # Count recent activity (last 24h)
        recent_activity = get_access_requests_collection().count_documents({
            "user_id": user_id,
            "created_at": {"$gte": datetime.utcnow() - timedelta(hours=24)}
        })
        
        return {
            "risk_score": round(risk_score, 2),
            "trust_score": round(trust_score, 2),
            "risk_level": risk_level,
            "critical_events": critical_events,
            "trusted_devices": trusted_devices,
            "total_devices": total_devices,
            "recent_activity": recent_activity,
            "contributing_factors": events,
            "last_updated": datetime.utcnow(),
        }

"""
Real Device Trust Service
CRITICAL: Device trust state is stored in database
NOT hardcoded, NOT calculated on the fly
"""

from datetime import datetime
from typing import Dict, Any, Optional, List
try:
    from database import (
        get_device_collection,
        get_user_collection,
        ObjectId,
    )
    from security.real_risk_engine import RealRiskEngine
except ImportError:
    from ..database import (
        get_device_collection,
        get_user_collection,
        ObjectId,
    )
    from .real_risk_engine import RealRiskEngine


class RealDeviceTrustService:
    """
    Production Device Trust Service
    Manages REAL device trust state in database
    """
    
    @staticmethod
    def register_device(
        user_id: str,
        device_name: str,
        device_type: str,
        device_fingerprint: str,
        ip_address: str,
        os: str = "unknown",
        browser: str = "unknown",
    ) -> Dict[str, Any]:
        """Register a new device for user"""
        device_doc = {
            "user_id": user_id,
            "device_name": device_name,
            "device_type": device_type,
            "device_fingerprint": device_fingerprint,
            "ip_address": ip_address,
            "os": os,
            "browser": browser,
            "is_trusted": False,  # Devices start as untrusted
            "trust_score": 0.0,
            "created_at": datetime.utcnow(),
            "updated_at": datetime.utcnow(),
            "last_used": datetime.utcnow(),
            "use_count": 1,
        }
        
        result = get_device_collection().insert_one(device_doc)
        
        # Record event
        RealRiskEngine.record_risk_event(
            user_id=user_id,
            event_type="device_registered",
            severity="low",
            description=f"New device registered: {device_name}",
            ip_address=ip_address,
            device_id=str(result.inserted_id),
        )
        
        return {
            "id": str(result.inserted_id),
            "device_name": device_name,
            "is_trusted": False,
            "created_at": device_doc["created_at"].isoformat(),
        }
    
    @staticmethod
    def mark_device_trusted(user_id: str, device_id: str) -> bool:
        """
        Mark device as trusted
        This is a PERSISTENT state change stored in database
        """
        try:
            result = get_device_collection().update_one(
                {
                    "_id": ObjectId(device_id),
                    "user_id": user_id
                },
                {
                    "$set": {
                        "is_trusted": True,
                        "trust_score": 100.0,
                        "updated_at": datetime.utcnow(),
                    }
                }
            )
            
            if result.modified_count > 0:
                # Record event
                RealRiskEngine.record_risk_event(
                    user_id=user_id,
                    event_type="device_trusted",
                    severity="low",
                    description="Device marked as trusted",
                    ip_address="unknown",
                    device_id=device_id,
                )
                return True
            
            return False
        except Exception as e:
            print(f"Error marking device trusted: {e}")
            return False
    
    @staticmethod
    def mark_device_untrusted(user_id: str, device_id: str) -> bool:
        """Revoke trust for a device"""
        try:
            result = get_device_collection().update_one(
                {
                    "_id": ObjectId(device_id),
                    "user_id": user_id
                },
                {
                    "$set": {
                        "is_trusted": False,
                        "trust_score": 0.0,
                        "updated_at": datetime.utcnow(),
                    }
                }
            )
            
            if result.modified_count > 0:
                RealRiskEngine.record_risk_event(
                    user_id=user_id,
                    event_type="device_untrusted",
                    severity="medium",
                    description="Device trust revoked",
                    ip_address="unknown",
                    device_id=device_id,
                )
                return True
            
            return False
        except Exception as e:
            print(f"Error revoking device trust: {e}")
            return False
    
    @staticmethod
    def get_device(user_id: str, device_id: str) -> Optional[Dict[str, Any]]:
        """Get REAL device data from database"""
        try:
            device = get_device_collection().find_one({
                "_id": ObjectId(device_id),
                "user_id": user_id
            })
            
            if device:
                return {
                    "id": str(device["_id"]),
                    "device_name": device.get("device_name", "Unknown"),
                    "device_type": device.get("device_type", "unknown"),
                    "os": device.get("os", "unknown"),
                    "browser": device.get("browser", "unknown"),
                    "is_trusted": device.get("is_trusted", False),
                    "trust_score": device.get("trust_score", 0),
                    "created_at": device.get("created_at").isoformat() if device.get("created_at") else None,
                    "last_used": device.get("last_used").isoformat() if device.get("last_used") else None,
                    "use_count": device.get("use_count", 0),
                }
            
            return None
        except Exception as e:
            print(f"Error getting device: {e}")
            return None
    
    @staticmethod
    def list_user_devices(user_id: str) -> List[Dict[str, Any]]:
        """Get ALL REAL devices for a user from database"""
        try:
            devices = list(get_device_collection().find({"user_id": user_id}).sort("created_at", -1))
            
            return [{
                "id": str(d["_id"]),
                "device_name": d.get("device_name", "Unknown"),
                "device_type": d.get("device_type", "unknown"),
                "os": d.get("os", "unknown"),
                "browser": d.get("browser", "unknown"),
                "is_trusted": d.get("is_trusted", False),
                "trust_score": d.get("trust_score", 0),
                "created_at": d.get("created_at").isoformat() if d.get("created_at") else None,
                "last_used": d.get("last_used").isoformat() if d.get("last_used") else None,
                "use_count": d.get("use_count", 0),
            } for d in devices]
        except Exception as e:
            print(f"Error listing devices: {e}")
            return []
    
    @staticmethod
    def record_device_usage(user_id: str, device_id: str, ip_address: str) -> bool:
        """Record that a device was used - updates statistics"""
        try:
            result = get_device_collection().update_one(
                {
                    "_id": ObjectId(device_id),
                    "user_id": user_id
                },
                {
                    "$set": {
                        "last_used": datetime.utcnow(),
                        "ip_address": ip_address,
                    },
                    "$inc": {
                        "use_count": 1,
                    }
                }
            )
            return result.modified_count > 0
        except Exception as e:
            print(f"Error recording device usage: {e}")
            return False
    
    @staticmethod
    def get_device_trust_score(user_id: str, device_id: str) -> float:
        """Get REAL trust score for device"""
        device = RealDeviceTrustService.get_device(user_id, device_id)
        return device["trust_score"] if device else 0.0

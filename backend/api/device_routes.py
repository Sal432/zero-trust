# backend/api/device_routes.py
"""Device management API routes for FastAPI"""

from fastapi import APIRouter, HTTPException, status, Header
from typing import Optional, List
from pydantic import BaseModel
from datetime import datetime
import hashlib
import json

try:
    from database import (
        get_device_collection,
        get_user_collection,
        get_audit_log_collection,
    )
    from auth.token_service import get_user_id_from_token
except ImportError:
    from ..database import (
        get_device_collection,
        get_user_collection,
        get_audit_log_collection,
    )
    from ..auth.token_service import get_user_id_from_token
from bson import ObjectId

router = APIRouter(prefix="/api/devices", tags=["devices"])


# Schemas
class DeviceRegisterRequest(BaseModel):
    """Device registration request"""
    device_name: str
    os: str
    browser: str
    device_fingerprint: Optional[str] = None


class DeviceResponse(BaseModel):
    """Device response"""
    id: str
    user_id: str
    device_name: str
    os: str
    browser: str
    fingerprint: str
    is_trusted: bool
    trust_score: float
    created_at: str
    updated_at: str
    last_seen: Optional[str] = None


class DeviceListResponse(BaseModel):
    """Device list response"""
    devices: List[DeviceResponse]
    total: int


def generate_fingerprint(device_info: dict) -> str:
    """Generate a device fingerprint hash"""
    fingerprint_str = json.dumps(device_info, sort_keys=True)
    return hashlib.sha256(fingerprint_str.encode()).hexdigest()


def get_user_id_from_header(authorization: Optional[str]) -> str:
    """Extract user ID from Authorization header"""
    if not authorization:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing authorization header",
        )

    parts = authorization.split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authorization header",
        )

    user_id = get_user_id_from_token(parts[1])
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
        )

    return user_id


def dict_to_response(device_dict: dict) -> DeviceResponse:
    """Convert MongoDB device document to response"""
    return DeviceResponse(
        id=str(device_dict["_id"]),
        user_id=str(device_dict["user_id"]),
        device_name=device_dict.get("device_name", "Unknown"),
        os=device_dict.get("os", "unknown"),
        browser=device_dict.get("browser", "unknown"),
        fingerprint=device_dict.get("fingerprint", ""),
        is_trusted=device_dict.get("is_trusted", False),
        trust_score=device_dict.get("trust_score", 0.0),
        created_at=device_dict.get("created_at", "").isoformat() if isinstance(device_dict.get("created_at"), datetime) else str(device_dict.get("created_at", "")),
        updated_at=device_dict.get("updated_at", "").isoformat() if isinstance(device_dict.get("updated_at"), datetime) else str(device_dict.get("updated_at", "")),
        last_seen=device_dict.get("last_seen", "").isoformat() if isinstance(device_dict.get("last_seen"), datetime) else device_dict.get("last_seen"),
    )


# Routes
@router.post("/register", response_model=DeviceResponse, status_code=status.HTTP_201_CREATED)
async def register_device(
    request: DeviceRegisterRequest,
    authorization: Optional[str] = Header(None),
):
    """Register a new device for the authenticated user"""
    user_id = get_user_id_from_header(authorization)

    # Verify user exists
    user = get_user_collection().find_one({"_id": ObjectId(user_id)})
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    # Generate fingerprint if not provided
    fingerprint = request.device_fingerprint or generate_fingerprint({
        "os": request.os,
        "browser": request.browser,
        "device_name": request.device_name,
    })

    # Check if device already exists (same user + fingerprint)
    existing_device = get_device_collection().find_one({
        "user_id": ObjectId(user_id),
        "fingerprint": fingerprint,
    })

    now = datetime.utcnow()

    if existing_device:
        # Update last_seen
        get_device_collection().update_one(
            {"_id": existing_device["_id"]},
            {
                "$set": {
                    "last_seen": now,
                    "updated_at": now,
                }
            },
        )
        # Log device seen event
        get_audit_log_collection().insert_one({
            "user_id": ObjectId(user_id),
            "action": "device_seen",
            "resource": "device",
            "status": "success",
            "details": {"device_id": str(existing_device["_id"])},
            "created_at": now,
        })
        return dict_to_response(existing_device)

    # Create new device
    device_doc = {
        "user_id": ObjectId(user_id),
        "device_name": request.device_name,
        "os": request.os,
        "browser": request.browser,
        "fingerprint": fingerprint,
        "is_trusted": False,
        "trust_score": 20.0,  # Start with low trust
        "created_at": now,
        "updated_at": now,
        "last_seen": now,
    }

    result = get_device_collection().insert_one(device_doc)
    device_doc["_id"] = result.inserted_id

    # Log device registration
    get_audit_log_collection().insert_one({
        "user_id": ObjectId(user_id),
        "action": "device_registered",
        "resource": "device",
        "status": "success",
        "details": {
            "device_id": str(result.inserted_id),
            "device_name": request.device_name,
            "os": request.os,
        },
        "created_at": now,
    })

    return dict_to_response(device_doc)


@router.get("/list", response_model=DeviceListResponse)
async def list_devices(authorization: Optional[str] = Header(None)):
    """List all devices for the authenticated user"""
    user_id = get_user_id_from_header(authorization)

    # Verify user exists
    user = get_user_collection().find_one({"_id": ObjectId(user_id)})
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    # Get all devices for this user
    devices = list(get_device_collection().find({"user_id": ObjectId(user_id)}))

    return DeviceListResponse(
        devices=[dict_to_response(d) for d in devices],
        total=len(devices),
    )


@router.post("/{device_id}/trust")
async def trust_device(
    device_id: str,
    authorization: Optional[str] = Header(None),
):
    """Mark a device as trusted"""
    user_id = get_user_id_from_header(authorization)

    try:
        device_oid = ObjectId(device_id)
    except Exception:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid device ID")

    # Verify device belongs to user
    device = get_device_collection().find_one({
        "_id": device_oid,
        "user_id": ObjectId(user_id),
    })

    if not device:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")

    now = datetime.utcnow()

    # Update device
    get_device_collection().update_one(
        {"_id": device_oid},
        {
            "$set": {
                "is_trusted": True,
                "trust_score": 80.0,
                "updated_at": now,
            }
        },
    )

    # Log trust action
    get_audit_log_collection().insert_one({
        "user_id": ObjectId(user_id),
        "action": "device_trusted",
        "resource": "device",
        "status": "success",
        "details": {"device_id": device_id},
        "created_at": now,
    })

    device["is_trusted"] = True
    device["trust_score"] = 80.0
    device["updated_at"] = now

    return {
        "success": True,
        "message": "Device marked as trusted",
        "device": dict_to_response(device),
    }


@router.post("/{device_id}/block")
async def block_device(
    device_id: str,
    authorization: Optional[str] = Header(None),
):
    """Block a device (set is_trusted to False)"""
    user_id = get_user_id_from_header(authorization)

    try:
        device_oid = ObjectId(device_id)
    except Exception:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid device ID")

    # Verify device belongs to user
    device = get_device_collection().find_one({
        "_id": device_oid,
        "user_id": ObjectId(user_id),
    })

    if not device:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")

    now = datetime.utcnow()

    # Update device
    get_device_collection().update_one(
        {"_id": device_oid},
        {
            "$set": {
                "is_trusted": False,
                "trust_score": 0.0,
                "updated_at": now,
            }
        },
    )

    # Log block action
    get_audit_log_collection().insert_one({
        "user_id": ObjectId(user_id),
        "action": "device_blocked",
        "resource": "device",
        "status": "success",
        "details": {"device_id": device_id},
        "created_at": now,
    })

    device["is_trusted"] = False
    device["trust_score"] = 0.0
    device["updated_at"] = now

    return {
        "success": True,
        "message": "Device blocked",
        "device": dict_to_response(device),
    }


@router.delete("/{device_id}")
async def delete_device(
    device_id: str,
    authorization: Optional[str] = Header(None),
):
    """Delete a device"""
    user_id = get_user_id_from_header(authorization)

    try:
        device_oid = ObjectId(device_id)
    except Exception:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid device ID")

    # Verify device belongs to user
    device = get_device_collection().find_one({
        "_id": device_oid,
        "user_id": ObjectId(user_id),
    })

    if not device:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")

    now = datetime.utcnow()

    # Delete device
    get_device_collection().delete_one({"_id": device_oid})

    # Log deletion
    get_audit_log_collection().insert_one({
        "user_id": ObjectId(user_id),
        "action": "device_deleted",
        "resource": "device",
        "status": "success",
        "details": {"device_id": device_id},
        "created_at": now,
    })

    return {"success": True, "message": "Device deleted"}

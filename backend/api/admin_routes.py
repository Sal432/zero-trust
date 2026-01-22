# backend/api/admin_routes.py
"""Admin API routes for FastAPI - User and policy management"""

from fastapi import APIRouter, HTTPException, status, Header
from typing import Optional, List
from pydantic import BaseModel, EmailStr, Field
from datetime import datetime, timedelta
from bson import ObjectId

try:
    from database import (
        get_user_collection,
        get_audit_log_collection,
    )
    from auth.password_utils import hash_password
    from auth.token_service import get_user_id_from_token
except ImportError:
    from ..database import (
        get_user_collection,
        get_audit_log_collection,
    )
    from ..auth.password_utils import hash_password
    from ..auth.token_service import get_user_id_from_token

router = APIRouter(prefix="/api/admin", tags=["admin"])


# ========================
# Schemas
# ========================

class AdminUserCreate(BaseModel):
    """Create user request"""
    email: EmailStr
    role: str = "user"


class AdminUserResponse(BaseModel):
    """User response"""
    id: str = Field(alias="_id")
    username: str
    email: str
    role: str
    is_active: bool
    created_at: datetime

    class Config:
        populate_by_name = True


class AdminUsersListResponse(BaseModel):
    """List users response"""
    data: List[AdminUserResponse]
    total: int


class AuditLogEntry(BaseModel):
    """Audit log entry"""
    id: str = Field(alias="_id")
    user_id: Optional[str] = None
    action: str
    resource: str
    status: str
    ip_address: str
    details: Optional[dict] = None
    created_at: datetime

    class Config:
        populate_by_name = True


class AuditLogsResponse(BaseModel):
    """Audit logs response"""
    data: List[AuditLogEntry]
    total: int


class AdminStatsResponse(BaseModel):
    """Admin stats response"""
    total_users: int
    active_users: int
    recent_logins: int
    failed_logins: int


# ========================
# Helper Functions
# ========================

def get_user_id_from_header_admin(authorization: Optional[str] = Header(None)) -> str:
    """Extract and validate user ID from Authorization header"""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid authorization header"
        )
    
    token = authorization.split(" ")[1]
    user_id = get_user_id_from_token(token)
    
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token"
        )
    
    return user_id


def check_admin_role(user_id: str):
    """Check if user has admin role"""
    users_col = get_user_collection()
    try:
        user = users_col.find_one({"_id": ObjectId(user_id)})
    except:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid user ID"
        )
    
    if not user or user.get("role") != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions. Admin role required."
        )


def log_admin_action(user_id: str, action: str, resource: str, ip_address: str = "0.0.0.0"):
    """Log admin action to audit log"""
    audit_col = get_audit_log_collection()
    audit_col.insert_one({
        "user_id": user_id,
        "action": action,
        "resource": resource,
        "status": "success",
        "ip_address": ip_address,
        "details": {},
        "created_at": datetime.utcnow()
    })


# ========================
# User Management Endpoints
# ========================

@router.get("/users", response_model=AdminUsersListResponse)
async def list_users(
    authorization: Optional[str] = Header(None),
    page: int = 1,
    limit: int = 20
):
    """List all users (admin only)"""
    user_id = get_user_id_from_header_admin(authorization)
    check_admin_role(user_id)
    
    users_col = get_user_collection()
    
    # Calculate skip
    skip = (page - 1) * limit
    
    # Get total count
    total = users_col.count_documents({})
    
    # Get users
    cursor = users_col.find({}).skip(skip).limit(limit)
    users = []
    for user in cursor:
        users.append({
            "_id": str(user["_id"]),
            "username": user.get("username", ""),
            "email": user.get("email", ""),
            "role": user.get("role", "user"),
            "is_active": user.get("is_active", True),
            "created_at": user.get("created_at", datetime.utcnow())
        })
    
    log_admin_action(user_id, "LIST_USERS", "users")
    
    return AdminUsersListResponse(data=users, total=total)


@router.get("/users/{user_id_param}", response_model=AdminUserResponse)
async def get_user(
    user_id_param: str,
    authorization: Optional[str] = Header(None)
):
    """Get specific user details (admin only)"""
    user_id = get_user_id_from_header_admin(authorization)
    check_admin_role(user_id)
    
    users_col = get_user_collection()
    
    try:
        user = users_col.find_one({"_id": ObjectId(user_id_param)})
    except:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid user ID"
        )
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    log_admin_action(user_id, "VIEW_USER", f"user_{user_id_param}")
    
    return AdminUserResponse(
        _id=str(user["_id"]),
        username=user.get("username", ""),
        email=user.get("email", ""),
        role=user.get("role", "user"),
        is_active=user.get("is_active", True),
        created_at=user.get("created_at", datetime.utcnow())
    )


@router.post("/users", status_code=status.HTTP_201_CREATED)
async def create_admin_user(
    req: AdminUserCreate,
    authorization: Optional[str] = Header(None)
):
    """Create a new user (admin only)"""
    user_id = get_user_id_from_header_admin(authorization)
    check_admin_role(user_id)
    
    users_col = get_user_collection()
    
    # Check if user exists
    if users_col.find_one({"email": req.email}):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User with this email already exists"
        )
    
    # Create new user with temporary password
    temp_password = "TempPassword123!"
    new_user = {
        "username": req.email.split("@")[0],
        "email": req.email,
        "role": req.role,
        "password_hash": hash_password(temp_password),
        "is_active": True,
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow()
    }
    
    result = users_col.insert_one(new_user)
    
    log_admin_action(user_id, "CREATE_USER", "users")
    
    return {
        "id": str(result.inserted_id),
        "email": req.email,
        "role": req.role,
        "temp_password": temp_password,
        "message": "User created successfully. Provide temp password to user."
    }


@router.delete("/users/{user_id_param}", status_code=status.HTTP_200_OK)
async def delete_user(
    user_id_param: str,
    authorization: Optional[str] = Header(None)
):
    """Delete a user (admin only)"""
    user_id = get_user_id_from_header_admin(authorization)
    check_admin_role(user_id)
    
    if user_id == user_id_param:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot delete your own account"
        )
    
    users_col = get_user_collection()
    
    try:
        result = users_col.delete_one({"_id": ObjectId(user_id_param)})
    except:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid user ID"
        )
    
    if result.deleted_count == 0:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    log_admin_action(user_id, "DELETE_USER", f"user_{user_id_param}")
    
    return {"message": "User deleted successfully"}


@router.post("/users/{user_id_param}/lock", status_code=status.HTTP_200_OK)
async def lock_user(
    user_id_param: str,
    authorization: Optional[str] = Header(None)
):
    """Lock a user account (admin only)"""
    user_id = get_user_id_from_header_admin(authorization)
    check_admin_role(user_id)
    
    users_col = get_user_collection()
    
    try:
        users_col.update_one(
            {"_id": ObjectId(user_id_param)},
            {"$set": {"is_active": False, "updated_at": datetime.utcnow()}}
        )
    except:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid user ID"
        )
    
    log_admin_action(user_id, "LOCK_USER", f"user_{user_id_param}")
    
    return {"message": "User locked successfully"}


@router.post("/users/{user_id_param}/unlock", status_code=status.HTTP_200_OK)
async def unlock_user(
    user_id_param: str,
    authorization: Optional[str] = Header(None)
):
    """Unlock a user account (admin only)"""
    user_id = get_user_id_from_header_admin(authorization)
    check_admin_role(user_id)
    
    users_col = get_user_collection()
    
    try:
        users_col.update_one(
            {"_id": ObjectId(user_id_param)},
            {"$set": {"is_active": True, "updated_at": datetime.utcnow()}}
        )
    except:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid user ID"
        )
    
    log_admin_action(user_id, "UNLOCK_USER", f"user_{user_id_param}")
    
    return {"message": "User unlocked successfully"}


# ========================
# Audit Log Endpoints
# ========================

@router.get("/audit-logs", response_model=AuditLogsResponse)
async def get_audit_logs(
    authorization: Optional[str] = Header(None),
    page: int = 1,
    limit: int = 50,
    action: Optional[str] = None
):
    """Get audit logs (admin only)"""
    user_id = get_user_id_from_header_admin(authorization)
    check_admin_role(user_id)
    
    audit_col = get_audit_log_collection()
    
    # Build query
    query = {}
    if action:
        query["action"] = action
    
    # Calculate skip
    skip = (page - 1) * limit
    
    # Get total count
    total = audit_col.count_documents(query)
    
    # Get logs
    cursor = audit_col.find(query).sort("created_at", -1).skip(skip).limit(limit)
    logs = []
    for log in cursor:
        user_id_val = log.get("user_id")
        if isinstance(user_id_val, ObjectId):
            user_id_val = str(user_id_val)
        logs.append({
            "_id": str(log["_id"]),
            "user_id": user_id_val,
            "action": log.get("action", ""),
            "resource": log.get("resource", ""),
            "status": log.get("status", "success"),
            "ip_address": log.get("ip_address", "0.0.0.0"),
            "details": log.get("details"),
            "created_at": log.get("created_at", datetime.utcnow())
        })
    
    return AuditLogsResponse(data=logs, total=total)


# ========================
# Admin Stats Endpoint
# ========================

@router.get("/stats", response_model=AdminStatsResponse)
async def get_admin_stats(
    authorization: Optional[str] = Header(None)
):
    """Get system statistics (admin only)"""
    user_id = get_user_id_from_header_admin(authorization)
    check_admin_role(user_id)
    
    users_col = get_user_collection()
    audit_col = get_audit_log_collection()
    
    # Get stats
    total_users = users_col.count_documents({})
    active_users = users_col.count_documents({"is_active": True})
    
    # Get login events from last 7 days
    one_week_ago = datetime.utcnow() - timedelta(days=7)
    
    recent_logins = audit_col.count_documents({
        "action": "LOGIN",
        "status": "success",
        "created_at": {"$gte": one_week_ago}
    })
    
    failed_logins = audit_col.count_documents({
        "action": "LOGIN",
        "status": "failed",
        "created_at": {"$gte": one_week_ago}
    })
    
    return AdminStatsResponse(
        total_users=total_users,
        active_users=active_users,
        recent_logins=recent_logins,
        failed_logins=failed_logins
    )

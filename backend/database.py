# backend/database.py
"""MongoDB database models and connection."""

from datetime import datetime
from typing import Optional, Dict, Any
from bson import ObjectId
from pymongo import MongoClient
from pymongo.errors import ServerSelectionTimeoutError, DuplicateKeyError
from pydantic import BaseModel, Field, field_validator
import os
from dotenv import load_dotenv

load_dotenv()

# MongoDB Connection
MONGODB_URI = os.getenv("MONGODB_URI", "mongodb://localhost:27017")
DATABASE_NAME = os.getenv("DATABASE_NAME", "zerotrust_db")

# ========================
# Pydantic Models (Schemas)
# ========================

class UserBase(BaseModel):
    """Base user schema."""
    username: str
    email: str
    role: str = "user"


class UserCreate(UserBase):
    """User creation schema."""
    password: str


class UserInDB(UserBase):
    """User in database schema."""
    id: str = Field(alias="_id")
    password_hash: str
    is_active: bool = True
    created_at: datetime
    updated_at: Optional[datetime] = None

    @field_validator('id', mode='before')
    @classmethod
    def convert_id(cls, v):
        """Convert ObjectId to string"""
        if isinstance(v, ObjectId):
            return str(v)
        return v

    class Config:
        populate_by_name = True


class User(UserBase):
    """User response schema."""
    id: str = Field(alias="_id")
    is_active: bool
    created_at: datetime
    updated_at: Optional[datetime] = None

    @field_validator('id', mode='before')
    @classmethod
    def convert_id(cls, v):
        """Convert ObjectId to string"""
        if isinstance(v, ObjectId):
            return str(v)
        return v

    class Config:
        populate_by_name = True


class DeviceBase(BaseModel):
    """Base device schema."""
    user_id: str
    device_name: str
    device_type: str
    os: str = "unknown"
    ip_address: str
    trust_score: float = 100.0


class DeviceInDB(DeviceBase):
    """Device in database schema."""
    id: str = Field(alias="_id")
    is_trusted: bool = True
    created_at: datetime
    updated_at: datetime

    @field_validator('id', mode='before')
    @classmethod
    def convert_id(cls, v):
        """Convert ObjectId to string"""
        if isinstance(v, ObjectId):
            return str(v)
        return v

    class Config:
        populate_by_name = True


class SessionBase(BaseModel):
    """Base session schema."""
    user_id: str
    device_id: Optional[str] = None
    ip_address: str


class SessionInDB(SessionBase):
    """Session in database schema."""
    id: str = Field(alias="_id")
    token: str
    expires_at: datetime
    created_at: datetime
    updated_at: datetime
    is_active: bool = True

    @field_validator('id', mode='before')
    @classmethod
    def convert_id(cls, v):
        """Convert ObjectId to string"""
        if isinstance(v, ObjectId):
            return str(v)
        return v

    class Config:
        populate_by_name = True


class AuditLogBase(BaseModel):
    """Base audit log schema."""
    user_id: Optional[str] = None
    action: str
    resource: str
    status: str = "success"
    ip_address: str


class AuditLogInDB(AuditLogBase):
    """Audit log in database schema."""
    id: str = Field(alias="_id")
    created_at: datetime
    details: Optional[Dict[str, Any]] = None

    @field_validator('id', mode='before')
    @classmethod
    def convert_id(cls, v):
        """Convert ObjectId to string"""
        if isinstance(v, ObjectId):
            return str(v)
        return v

    class Config:
        populate_by_name = True


# MongoDB Client and Database
_client: Optional[MongoClient] = None
_db = None


def get_database():
    """Get the MongoDB database instance"""
    global _db
    if _db is None:
        raise RuntimeError("Database not initialized. Call init_db() first.")
    return _db


def get_user_collection():
    """Get the users collection"""
    return get_database()["users"]


def get_device_collection():
    """Get the devices collection"""
    return get_database()["devices"]


def get_session_collection():
    """Get the sessions collection"""
    return get_database()["sessions"]


def get_audit_log_collection():
    """Get the audit logs collection"""
    return get_database()["audit_logs"]


def get_risk_events_collection():
    """Get the risk events collection - REAL events for risk calculation"""
    return get_database()["risk_events"]


def get_access_requests_collection():
    """Get the access requests collection - REAL access decision records"""
    return get_database()["access_requests"]


def init_db(mongodb_uri: str, database_name: str):
    """Initialize MongoDB connection"""
    global _client, _db

    try:
        _client = MongoClient(mongodb_uri, serverSelectionTimeoutMS=5000)
        _client.admin.command("ping")  # Verify connection
        _db = _client[database_name]

        # Create indexes
        get_user_collection().create_index("username", unique=True)
        get_user_collection().create_index("email", unique=True)

        get_device_collection().create_index("user_id")
        get_session_collection().create_index("user_id")
        get_session_collection().create_index("expires_at")
        get_audit_log_collection().create_index("user_id")
        
        # REAL risk tracking indexes
        get_risk_events_collection().create_index("user_id")
        get_risk_events_collection().create_index("timestamp")
        get_risk_events_collection().create_index([("user_id", 1), ("timestamp", -1)])
        
        get_access_requests_collection().create_index("user_id")
        get_access_requests_collection().create_index("created_at")
        get_access_requests_collection().create_index("decision")

        print(f"[OK] Connected to MongoDB database: {database_name}")
        return True
    except ServerSelectionTimeoutError as e:
        print(f"[ERROR] Failed to connect to MongoDB: {e}")
        return False
    except Exception as e:
        print(f"[ERROR] Database initialization error: {e}")
        return False


def close_db():
    """Close MongoDB connection"""
    global _client
    if _client:
        _client.close()


# Helper functions
def user_exists(username: str) -> bool:
    """Check if user exists by username"""
    return get_user_collection().find_one({"username": username}) is not None


def email_exists(email: str) -> bool:
    """Check if email exists"""
    return get_user_collection().find_one({"email": email}) is not None


def create_user(user_create: UserCreate, password_hash: str) -> Optional[UserInDB]:
    """Create a new user"""
    user_doc = {
        "username": user_create.username,
        "email": user_create.email,
        "password_hash": password_hash,
        "role": user_create.role,
        "is_active": True,
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
    }

    try:
        result = get_user_collection().insert_one(user_doc)
        user_doc["_id"] = result.inserted_id
        return UserInDB(**user_doc)
    except DuplicateKeyError:
        return None


def get_user_by_id(user_id: str) -> Optional[UserInDB]:
    """Get user by ID"""
    try:
        user = get_user_collection().find_one({"_id": ObjectId(user_id)})
        if user:
            return UserInDB(**user)
    except Exception:
        pass
    return None


def get_user_by_username(username: str) -> Optional[UserInDB]:
    """Get user by username"""
    user = get_user_collection().find_one({"username": username})
    if user:
        return UserInDB(**user)
    return None


def create_test_user():
    """Create a test user for development"""
    from auth.password_utils import hash_password

    if not user_exists("admin"):
        user_create = UserCreate(
            username="admin",
            email="admin@example.com",
            password="password123",
            role="admin",
        )
        password_hash = hash_password(user_create.password)
        create_user(user_create, password_hash)
        print("[OK] Test user created: admin / password123")

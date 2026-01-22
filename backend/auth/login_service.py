"""
Login Service - Handles user authentication and JWT token generation
"""
import jwt
import os
from datetime import datetime, timedelta
from typing import Tuple, Optional
from backend.database import get_user_collection
from backend.auth.password_utils import verify_password

SECRET_KEY = os.getenv("JWT_SECRET_KEY", "your-secret-key-change-in-production")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30


def generate_access_token(user_id: str, username: str) -> str:
    """Generate JWT access token"""
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    payload = {
        "sub": user_id,
        "username": username,
        "exp": expire,
        "iat": datetime.utcnow()
    }
    token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
    return token


def verify_access_token(token: str) -> Optional[dict]:
    """Verify and decode JWT token"""
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id: str = payload.get("sub")
        username: str = payload.get("username")
        if user_id is None or username is None:
            return None
        return {"user_id": user_id, "username": username}
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None


def login_user(username: str, password: str) -> Tuple[bool, Optional[str], Optional[dict]]:
    """
    Authenticate user with username/password
    Returns: (success, token, user_data)
    """
    try:
        users_col = get_user_collection()
        user = users_col.find_one({"username": username})
        
        if not user:
            return False, None, None
        
        if not verify_password(password, user.get("password_hash", "")):
            return False, None, None
        
        # Generate token
        token = generate_access_token(str(user["_id"]), username)
        
        # Update last_login
        users_col.update_one(
            {"_id": user["_id"]},
            {"$set": {"last_login": datetime.utcnow()}}
        )
        
        user_data = {
            "id": str(user["_id"]),
            "username": user.get("username"),
            "email": user.get("email"),
            "role": user.get("role", "user"),
            "organization_id": user.get("organization_id")
        }
        
        return True, token, user_data
    
    except Exception as e:
        print(f"Login error: {e}")
        return False, None, None


def create_default_user():
    """Create default test user if doesn't exist"""
    try:
        users_col = get_user_collection()
        
        # Check if admin user exists
        admin = users_col.find_one({"username": "admin"})
        if admin:
            return
        
        # Import here to avoid circular imports
        from backend.auth.password_utils import hash_password
        
        default_users = [
            {
                "username": "admin",
                "email": "admin@zerotrust.local",
                "password_hash": hash_password("admin123"),
                "role": "admin",
                "organization_id": "org_default",
                "is_active": True,
                "created_at": datetime.utcnow(),
                "last_login": None
            },
            {
                "username": "user",
                "email": "user@zerotrust.local",
                "password_hash": hash_password("user123"),
                "role": "user",
                "organization_id": "org_default",
                "is_active": True,
                "created_at": datetime.utcnow(),
                "last_login": None
            }
        ]
        
        users_col.insert_many(default_users)
        print("[OK] Default users created: admin/admin123, user/user123")
    
    except Exception as e:
        print(f"Error creating default users: {e}")

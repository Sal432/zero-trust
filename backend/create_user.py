# Script to manually create a test user in MongoDB
"""Create a test user for development"""

import sys
import os

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from database import init_db, create_user, user_exists, UserCreate
from auth.password_utils import hash_password
from config import get_settings

def main():
    settings = get_settings()
    
    # Initialize database connection
    if not init_db(settings.MONGODB_URI, settings.DATABASE_NAME):
        print("[ERROR] Failed to connect to MongoDB")
        print(f"URI: {settings.MONGODB_URI}")
        print(f"Database: {settings.DATABASE_NAME}")
        return
    
    # Create admin user
    if user_exists("admin"):
        print("[INFO] User 'admin' already exists")
    else:
        user_create = UserCreate(
            username="admin",
            email="admin@example.com",
            password="password123",
            role="admin",
        )
        password_hash = hash_password(user_create.password)
        user = create_user(user_create, password_hash)
        
        if user:
            print("[OK] Test user created successfully!")
            print("Username: admin")
            print("Email: admin@example.com")
            print("Password: password123")
        else:
            print("[ERROR] Failed to create user")
    
    # Create regular user
    if user_exists("testuser"):
        print("[INFO] User 'testuser' already exists")
    else:
        user_create = UserCreate(
            username="testuser",
            email="test@example.com",
            password="TestPass123!",
            role="user",
        )
        password_hash = hash_password(user_create.password)
        user = create_user(user_create, password_hash)
        
        if user:
            print("[OK] Test user 'testuser' created successfully!")
            print("Username: testuser")
            print("Email: test@example.com")
            print("Password: TestPass123!")

if __name__ == "__main__":
    main()

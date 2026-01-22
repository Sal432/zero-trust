# backend/tests/conftest.py
"""Pytest configuration and fixtures."""

import pytest
import os
from datetime import datetime

# Set testing environment
os.environ['FLASK_ENV'] = 'testing'

from app import app
from database import db
from auth.auth_service import AuthService


@pytest.fixture
def client():
    """Create Flask test client."""
    app.config['TESTING'] = True
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///:memory:'
    
    with app.app_context():
        db.create_all()
        yield app.test_client()
        db.session.remove()
        db.drop_all()


@pytest.fixture
def test_user(client):
    """Create a test user."""
    from database import User
    
    user = User(
        username='testuser',
        email='test@example.com',
        password_hash=AuthService.hash_password('TestPass123!'),
        role='user',
        is_active=True,
    )
    
    db.session.add(user)
    db.session.commit()
    
    return user


@pytest.fixture
def test_admin(client):
    """Create a test admin user."""
    from database import User
    
    admin = User(
        username='admin',
        email='admin@example.com',
        password_hash=AuthService.hash_password('AdminPass123!'),
        role='admin',
        is_active=True,
    )
    
    db.session.add(admin)
    db.session.commit()
    
    return admin


@pytest.fixture
def auth_token(client, test_user):
    """Get authentication token for test user."""
    from auth.token_service import TokenService
    
    token = TokenService.create_token(
        user_id=test_user.id,
        session_id=1,
    )
    
    return token

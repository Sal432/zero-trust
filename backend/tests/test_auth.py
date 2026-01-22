# backend/tests/test_auth.py
"""Tests for authentication module."""

import pytest
from datetime import datetime


def test_user_login_success(client, test_user):
    """Test successful user login."""
    response = client.post('/api/auth/login', json={
        'username': 'testuser',
        'password': 'TestPass123!',
    })
    
    assert response.status_code == 200
    data = response.get_json()
    assert 'access_token' in data
    assert 'refresh_token' in data
    assert data['username'] == 'testuser'


def test_user_login_invalid_password(client, test_user):
    """Test login with invalid password."""
    response = client.post('/api/auth/login', json={
        'username': 'testuser',
        'password': 'WrongPassword123!',
    })
    
    assert response.status_code == 401
    assert 'Invalid credentials' in response.get_json()['error']


def test_user_login_nonexistent(client):
    """Test login for nonexistent user."""
    response = client.post('/api/auth/login', json={
        'username': 'nonexistent',
        'password': 'SomePass123!',
    })
    
    assert response.status_code == 401


def test_user_logout(client, auth_token):
    """Test user logout."""
    response = client.post(
        '/api/auth/logout',
        headers={'Authorization': f'Bearer {auth_token}'},
    )
    
    assert response.status_code == 200
    assert 'Logged out' in response.get_json()['message']


def test_token_refresh(client, test_user):
    """Test refresh token functionality."""
    from auth.token_service import TokenService
    
    refresh_token = TokenService.create_token(
        user_id=test_user.id,
        session_id=1,
        expires_in_hours=168,
        token_type='refresh',
    )
    
    response = client.post('/api/auth/refresh', json={
        'refresh_token': refresh_token,
    })
    
    assert response.status_code == 200
    data = response.get_json()
    assert 'access_token' in data


def test_protected_endpoint_without_token(client):
    """Test accessing protected endpoint without token."""
    response = client.get('/api/devices/')
    
    assert response.status_code == 401


def test_protected_endpoint_with_token(client, test_user, auth_token):
    """Test accessing protected endpoint with valid token."""
    response = client.get(
        '/api/devices/',
        headers={'Authorization': f'Bearer {auth_token}'},
    )
    
    assert response.status_code == 200

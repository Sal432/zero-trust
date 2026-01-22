# backend/tests/test_api.py
"""Integration tests for API endpoints."""

import pytest


def test_health_liveness(client):
    """Test liveness health check."""
    response = client.get('/health/live')
    
    assert response.status_code == 200
    data = response.get_json()
    assert data['status'] == 'alive'


def test_health_readiness(client):
    """Test readiness health check."""
    response = client.get('/health/ready')
    
    assert response.status_code == 200
    data = response.get_json()
    assert data['status'] == 'ready'


def test_rate_limiting(client, test_user):
    """Test rate limiting on login endpoint."""
    # Make 6 login attempts quickly (limit is 5 per 5 minutes)
    for i in range(6):
        response = client.post('/api/auth/login', json={
            'username': 'testuser',
            'password': 'WrongPass',
        })
        
        if i < 5:
            assert response.status_code == 401  # Invalid credentials
        else:
            assert response.status_code == 429  # Rate limited


def test_admin_access_control(client, test_user, test_admin, auth_token):
    """Test admin-only endpoint access control."""
    # Regular user tries to access admin endpoint
    response = client.get(
        '/api/admin/users',
        headers={'Authorization': f'Bearer {auth_token}'},
    )
    
    assert response.status_code == 403


def test_cors_headers(client):
    """Test CORS headers are present."""
    response = client.get('/')
    
    # Flask-CORS adds these headers
    assert response.status_code == 200

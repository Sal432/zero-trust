# backend/tests/test_zerotrust.py
"""Tests for Zero Trust decision engine."""

import pytest


def test_evaluate_access_allowed(client, test_user, auth_token):
    """Test Zero Trust evaluation allowing access."""
    response = client.post(
        '/api/zerotrust/evaluate',
        json={
            'resource': 'profile',
            'action': 'read',
        },
        headers={'Authorization': f'Bearer {auth_token}'},
    )
    
    assert response.status_code == 200
    data = response.get_json()
    assert 'decision' in data
    assert 'risk_score' in data


def test_get_risk_score(client, test_user, auth_token):
    """Test getting current risk score."""
    response = client.get(
        '/api/zerotrust/risk-score',
        headers={'Authorization': f'Bearer {auth_token}'},
    )
    
    assert response.status_code == 200
    data = response.get_json()
    assert 'risk_score' in data
    assert isinstance(data['risk_score'], int)
    assert 0 <= data['risk_score'] <= 100


def test_check_policy(client, test_user, auth_token):
    """Test policy check endpoint."""
    response = client.get(
        '/api/zerotrust/policy/profile/read',
        headers={'Authorization': f'Bearer {auth_token}'},
    )
    
    assert response.status_code in [200, 403]
    data = response.get_json()
    assert 'decision' in data
    assert data['resource'] == 'profile'
    assert data['action'] == 'read'


def test_protected_resource_access(client, test_user, auth_token):
    """Test accessing protected resource."""
    response = client.get(
        '/api/zerotrust/protected-resource/resource-123',
        headers={'Authorization': f'Bearer {auth_token}'},
    )
    
    assert response.status_code == 200
    data = response.get_json()
    assert data['resource_id'] == 'resource-123'

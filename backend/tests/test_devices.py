# backend/tests/test_devices.py
"""Tests for device management module."""

import pytest


def test_list_user_devices(client, test_user, auth_token):
    """Test listing user devices."""
    response = client.get(
        '/api/devices/',
        headers={'Authorization': f'Bearer {auth_token}'},
    )
    
    assert response.status_code == 200
    data = response.get_json()
    assert 'devices' in data
    assert data['count'] == 0


def test_register_device(client, test_user, auth_token):
    """Test device registration."""
    response = client.post(
        '/api/devices/register',
        json={
            'device_name': 'Test Laptop',
            'os': 'Windows 10',
            'browser': 'Chrome',
            'device_fingerprint': 'test-fingerprint-123',
        },
        headers={'Authorization': f'Bearer {auth_token}'},
    )
    
    assert response.status_code == 201
    data = response.get_json()
    assert data['device']['device_name'] == 'Test Laptop'
    assert data['device']['is_trusted'] == False


def test_register_duplicate_device(client, test_user, auth_token):
    """Test registering same device twice."""
    device_data = {
        'device_name': 'Test Laptop',
        'os': 'Windows 10',
        'browser': 'Chrome',
        'device_fingerprint': 'test-fingerprint-123',
    }
    
    # First registration
    response1 = client.post(
        '/api/devices/register',
        json=device_data,
        headers={'Authorization': f'Bearer {auth_token}'},
    )
    assert response1.status_code == 201
    
    # Second registration (duplicate)
    response2 = client.post(
        '/api/devices/register',
        json=device_data,
        headers={'Authorization': f'Bearer {auth_token}'},
    )
    assert response2.status_code == 409


def test_trust_device(client, test_user, auth_token):
    """Test trusting a device."""
    from database import Device, db
    
    device = Device(
        user_id=test_user.id,
        device_name='Test Device',
        fingerprint='test-fp-123',
        os='Windows',
        browser='Chrome',
        is_trusted=False,
    )
    db.session.add(device)
    db.session.commit()
    
    response = client.post(
        f'/api/devices/{device.id}/trust',
        headers={'Authorization': f'Bearer {auth_token}'},
    )
    
    assert response.status_code == 200
    data = response.get_json()
    assert data['device']['is_trusted'] == True


def test_delete_device(client, test_user, auth_token):
    """Test deleting a device."""
    from database import Device, db
    
    device = Device(
        user_id=test_user.id,
        device_name='Test Device',
        fingerprint='test-fp-456',
        os='Windows',
        browser='Chrome',
    )
    db.session.add(device)
    db.session.commit()
    device_id = device.id
    
    response = client.delete(
        f'/api/devices/{device_id}',
        headers={'Authorization': f'Bearer {auth_token}'},
    )
    
    assert response.status_code == 200
    
    # Verify device is deleted
    device_check = Device.query.get(device_id)
    assert device_check is None

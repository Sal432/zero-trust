# backend/tests/test_risk_engine.py
"""Tests for risk engine."""

import pytest
from datetime import datetime


def test_risk_calculation(test_user):
    """Test risk score calculation."""
    from security.risk_engine import RiskEngine
    
    risk_score = RiskEngine.calculate_risk(
        user=test_user,
        ip_address='192.168.1.1',
        geo_location='US',
        device_trusted=True,
        timestamp=datetime.utcnow(),
    )
    
    assert isinstance(risk_score, int)
    assert 0 <= risk_score <= 100


def test_risk_with_failed_logins(test_user):
    """Test risk calculation with failed login attempts."""
    from security.risk_engine import RiskEngine
    from database import db
    
    test_user.failed_login_attempts = 4
    db.session.commit()
    
    risk_score = RiskEngine.calculate_risk(
        user=test_user,
        ip_address='192.168.1.1',
        geo_location='US',
        device_trusted=True,
        timestamp=datetime.utcnow(),
    )
    
    assert risk_score > 0


def test_risk_with_untrusted_device(test_user):
    """Test risk with untrusted device."""
    from security.risk_engine import RiskEngine
    
    risk_score = RiskEngine.calculate_risk(
        user=test_user,
        ip_address='192.168.1.1',
        geo_location='US',
        device_trusted=False,
        timestamp=datetime.utcnow(),
    )
    
    assert risk_score >= 25  # Untrusted device adds risk

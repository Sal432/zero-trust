# backend/auth/mfa_service.py

import pyotp
import qrcode
import io
import base64
from datetime import datetime, timedelta
from typing import Optional, Dict

from flask import current_app

try:
    from database import db, User
except ImportError:
    from ..database import db, User


class MFAService:
    """
    Multi-Factor Authentication (TOTP-based)
    - Enable / Disable MFA
    - Generate secrets & QR codes
    - Verify OTP codes
    """

    ISSUER_NAME = "ZeroTrustPlatform"

    # =========================
    # Secret Management
    # =========================

    @staticmethod
    def generate_secret() -> str:
        return pyotp.random_base32()

    @staticmethod
    def get_totp(secret: str) -> pyotp.TOTP:
        return pyotp.TOTP(
            secret,
            interval=30,
            issuer=MFAService.ISSUER_NAME,
            name="Secure Login",
        )

    # =========================
    # Enable MFA
    # =========================

    @staticmethod
    def enable_mfa(user: User) -> Dict:
        if user.mfa_enabled:
            return {"success": False, "message": "MFA already enabled"}

        secret = MFAService.generate_secret()

        user.mfa_secret = secret
        user.mfa_enabled = False  # enabled after verification
        db.session.commit()

        qr_code = MFAService.generate_qr_code(user.username, secret)

        return {
            "success": True,
            "secret": secret,
            "qr_code_base64": qr_code,
        }

    # =========================
    # Verify MFA Setup
    # =========================

    @staticmethod
    def verify_mfa_setup(user: User, otp_code: str) -> bool:
        if not user.mfa_secret:
            return False

        totp = MFAService.get_totp(user.mfa_secret)

        if totp.verify(otp_code):
            user.mfa_enabled = True
            db.session.commit()
            return True

        return False

    # =========================
    # Verify Login OTP
    # =========================

    @staticmethod
    def verify_login_otp(user: User, otp_code: str) -> bool:
        if not user.mfa_enabled or not user.mfa_secret:
            return False

        totp = MFAService.get_totp(user.mfa_secret)
        return totp.verify(otp_code, valid_window=1)

    # =========================
    # Disable MFA
    # =========================

    @staticmethod
    def disable_mfa(user: User) -> bool:
        user.mfa_enabled = False
        user.mfa_secret = None
        db.session.commit()
        return True

    # =========================
    # QR Code Generator
    # =========================

    @staticmethod
    def generate_qr_code(username: str, secret: str) -> str:
        totp = MFAService.get_totp(secret)
        provisioning_uri = totp.provisioning_uri(
            name=username,
            issuer_name=MFAService.ISSUER_NAME,
        )

        qr = qrcode.make(provisioning_uri)
        buffer = io.BytesIO()
        qr.save(buffer, format="PNG")

        return base64.b64encode(buffer.getvalue()).decode("utf-8")

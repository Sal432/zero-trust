# backend/devices/device_manager.py

from typing import Optional
from datetime import datetime

from database import db, Device, User, AuditLog


class DeviceTrustLevel:
    TRUSTED = "TRUSTED"
    UNTRUSTED = "UNTRUSTED"
    BLOCKED = "BLOCKED"


class DeviceManager:
    """
    Device Trust Management Engine

    Responsibilities:
    - Device registration
    - Fingerprint verification
    - Trust evaluation
    - Continuous device monitoring
    """

    # =========================
    # Public API
    # =========================

    @staticmethod
    def register_device(
        user: User,
        fingerprint: str,
        device_name: str,
        os: str,
        browser: str,
    ) -> Device:
        device = Device.query.filter_by(fingerprint=fingerprint).first()

        if device:
            DeviceManager._update_last_seen(device)
            return device

        device = Device(
            user_id=user.id,
            fingerprint=fingerprint,
            device_name=device_name,
            os=os,
            browser=browser,
            is_trusted=False,
            last_seen=datetime.utcnow(),
        )

        db.session.add(device)
        db.session.commit()

        DeviceManager._audit(
            user=user,
            action="device_registered",
            resource=fingerprint,
            status=DeviceTrustLevel.UNTRUSTED,
        )

        return device

    @staticmethod
    def is_device_trusted(user: User, fingerprint: Optional[str]) -> bool:
        if not fingerprint:
            return False

        device = Device.query.filter_by(
            user_id=user.id,
            fingerprint=fingerprint,
        ).first()

        if not device:
            return False

        DeviceManager._update_last_seen(device)

        return device.is_trusted

    @staticmethod
    def trust_device(user: User, fingerprint: str) -> bool:
        device = Device.query.filter_by(
            user_id=user.id,
            fingerprint=fingerprint,
        ).first()

        if not device:
            return False

        device.is_trusted = True
        db.session.commit()

        DeviceManager._audit(
            user=user,
            action="device_trusted",
            resource=fingerprint,
            status=DeviceTrustLevel.TRUSTED,
        )

        return True

    @staticmethod
    def revoke_device(user: User, fingerprint: str) -> bool:
        device = Device.query.filter_by(
            user_id=user.id,
            fingerprint=fingerprint,
        ).first()

        if not device:
            return False

        db.session.delete(device)
        db.session.commit()

        DeviceManager._audit(
            user=user,
            action="device_revoked",
            resource=fingerprint,
            status=DeviceTrustLevel.BLOCKED,
        )

        return True

    # =========================
    # Internal Helpers
    # =========================

    @staticmethod
    def _update_last_seen(device: Device):
        device.last_seen = datetime.utcnow()
        db.session.commit()

    @staticmethod
    def _audit(
        user: User,
        action: str,
        resource: str,
        status: str,
    ):
        log = AuditLog(
            user_id=user.id,
            action=action,
            resource=resource,
            status=status,
        )
        db.session.add(log)
        db.session.commit()

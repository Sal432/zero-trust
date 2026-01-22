import os
import bcrypt
import jwt
from datetime import datetime, timedelta

try:
    from database import db, User, UserSession
    from log.audit_logger import AuditLogger
except ImportError:
    from ..database import db, User, UserSession
    from ..log.audit_logger import AuditLogger


# ======================
# Configuration
# ======================
SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-only")
ALGORITHM = "HS256"
TOKEN_EXPIRATION_HOURS = 24
MAX_LOGIN_ATTEMPTS = 5


class AuthService:
    # ----------------------
    # Password Handling
    # ----------------------
    @staticmethod
    def hash_password(password: str) -> str:
        salt = bcrypt.gensalt()
        hashed = bcrypt.hashpw(password.encode("utf-8"), salt)
        return hashed.decode("utf-8")

    @staticmethod
    def verify_password(password: str, hashed_password: str) -> bool:
        return bcrypt.checkpw(
            password.encode("utf-8"),
            hashed_password.encode("utf-8")
        )

    # ----------------------
    # JWT Handling (Identity Proof Only)
    # ----------------------
    @staticmethod
    def generate_token(user_id: int, session_id: int, role: str) -> str:
        payload = {
            "user_id": user_id,
            "session_id": session_id,
            "role": role,
            "iat": datetime.utcnow(),
            "exp": datetime.utcnow() + timedelta(hours=TOKEN_EXPIRATION_HOURS)
        }
        return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

    @staticmethod
    def verify_token(token: str):
        """
        Verifies token AND session validity
        """
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])

            session = UserSession.query.get(payload.get("session_id"))
            if not session or not session.is_active:
                return None

            if session.expires_at and session.expires_at < datetime.utcnow():
                session.is_active = False
                db.session.commit()
                return None

            return payload

        except jwt.ExpiredSignatureError:
            return None
        except jwt.InvalidTokenError:
            return None

    # ----------------------
    # Registration
    # ----------------------
    @staticmethod
    def register_user(username, email, password, role="user"):
        existing_user = User.query.filter(
            (User.username == username) | (User.email == email)
        ).first()

        if existing_user:
            return None, "Username or email already exists"

        user = User(
            username=username,
            email=email,
            password_hash=AuthService.hash_password(password),
            role=role
        )

        db.session.add(user)
        db.session.commit()

        AuditLogger.log_action(
            user_id=user.id,
            action="user_registered",
            resource="auth",
            status="SUCCESS"
        )

        return user, None

    # ----------------------
    # Login (Identity Only)
    # ----------------------
    @staticmethod
    def login(username, password, device_id=None, ip_address=None, user_agent=None):
        user = User.query.filter_by(username=username).first()

        if not user:
            AuditLogger.log_action(
                user_id=None,
                action="login_failed",
                resource="auth",
                status="FAILURE",
                details=f"Unknown user: {username}",
                ip_address=ip_address,
                user_agent=user_agent
            )
            return None, "Invalid credentials"

        if not user.is_active:
            return None, "Account is disabled"

        if user.account_locked:
            return None, "Account locked due to multiple failed attempts"

        if not AuthService.verify_password(password, user.password_hash):
            user.failed_login_attempts += 1

            if user.failed_login_attempts >= MAX_LOGIN_ATTEMPTS:
                user.account_locked = True

            db.session.commit()

            AuditLogger.log_action(
                user_id=user.id,
                action="login_failed",
                resource="auth",
                status="FAILURE",
                details=f"Failed attempt {user.failed_login_attempts}",
                ip_address=ip_address,
                user_agent=user_agent
            )
            return None, "Invalid credentials"

        # Successful login
        user.failed_login_attempts = 0
        user.last_login = datetime.utcnow()

        # Create Zero Trust Session
        session = UserSession(
            user_id=user.id,
            device_id=device_id,
            ip_address=ip_address,
            expires_at=datetime.utcnow() + timedelta(hours=TOKEN_EXPIRATION_HOURS)
        )

        db.session.add(session)
        db.session.commit()

        token = AuthService.generate_token(
            user_id=user.id,
            session_id=session.id,
            role=user.role
        )

        AuditLogger.log_action(
            user_id=user.id,
            action="login_success",
            resource="auth",
            status="SUCCESS",
            ip_address=ip_address,
            user_agent=user_agent
        )

        return {
            "token": token,
            "session_id": session.id,
            "user": user.to_dict()
        }, None

    # ----------------------
    # Logout (Token Revocation)
    # ----------------------
    @staticmethod
    def logout(session_id, user_id, ip_address=None):
        session = UserSession.query.get(session_id)

        if session:
            session.is_active = False
            db.session.commit()

        AuditLogger.log_action(
            user_id=user_id,
            action="logout",
            resource="auth",
            status="SUCCESS",
            ip_address=ip_address
        )

        return True

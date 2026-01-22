# backend/auth/session_manager.py
"""Session management utilities."""

from datetime import datetime, timedelta
from typing import Optional
try:
    from database import db, UserSession, User
except ImportError:
    from ..database import db, UserSession, User


class SessionManager:
    """Manage user sessions."""
    
    @staticmethod
    def create_session(
        user_id: int,
        ip_address: str,
        user_agent: str,
        expires_in_hours: int = 24,
    ) -> UserSession:
        """
        Create a new user session.
        
        Args:
            user_id: User ID
            ip_address: Client IP address
            user_agent: Client user agent
            expires_in_hours: Session expiration time in hours
        
        Returns:
            Created UserSession
        """
        session = UserSession(
            user_id=user_id,
            ip_address=ip_address,
            user_agent=user_agent,
            is_active=True,
            expires_at=datetime.utcnow() + timedelta(hours=expires_in_hours),
        )
        db.session.add(session)
        db.session.commit()
        return session
    
    @staticmethod
    def invalidate_session(session_id: int) -> bool:
        """
        Invalidate a session.
        
        Args:
            session_id: Session ID
        
        Returns:
            True if session was invalidated
        """
        session = UserSession.query.get(session_id)
        if session:
            session.invalidate()
            return True
        return False
    
    @staticmethod
    def invalidate_all_sessions(user_id: int) -> int:
        """
        Invalidate all sessions for a user.
        
        Args:
            user_id: User ID
        
        Returns:
            Number of sessions invalidated
        """
        sessions = UserSession.query.filter_by(user_id=user_id, is_active=True).all()
        count = len(sessions)
        
        for session in sessions:
            session.invalidate()
        
        db.session.commit()
        return count
    
    @staticmethod
    def get_active_sessions(user_id: int) -> list:
        """
        Get all active sessions for a user.
        
        Args:
            user_id: User ID
        
        Returns:
            List of active UserSession objects
        """
        return UserSession.query.filter(
            UserSession.user_id == user_id,
            UserSession.is_active == True,
            (UserSession.expires_at.is_(None) | (UserSession.expires_at > datetime.utcnow())),
        ).all()
    
    @staticmethod
    def cleanup_expired_sessions() -> int:
        """
        Delete expired sessions.
        
        Returns:
            Number of sessions deleted
        """
        expired = UserSession.query.filter(
            UserSession.expires_at < datetime.utcnow()
        ).delete()
        
        db.session.commit()
        return expired
    
    @staticmethod
    def refresh_session(session_id: int, expires_in_hours: int = 24) -> bool:
        """
        Refresh session expiration time.
        
        Args:
            session_id: Session ID
            expires_in_hours: New expiration time
        
        Returns:
            True if session was refreshed
        """
        session = UserSession.query.get(session_id)
        if session and session.is_active:
            session.refresh_expiration(expires_in_hours)
            return True
        return False

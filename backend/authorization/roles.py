# backend/authorization/roles.py
"""Role-based access control (RBAC) definitions."""

from enum import Enum
from typing import List


class Role(Enum):
    """System roles."""
    
    ADMIN = "admin"
    MANAGER = "manager"
    USER = "user"
    GUEST = "guest"


class RoleManager:
    """Manage roles and permissions."""
    
    # Role hierarchy (higher number = more permissions)
    ROLE_HIERARCHY = {
        Role.GUEST: 0,
        Role.USER: 1,
        Role.MANAGER: 2,
        Role.ADMIN: 3,
    }
    
    ROLE_DESCRIPTIONS = {
        Role.ADMIN: "Administrator with full system access",
        Role.MANAGER: "Manager with team management capabilities",
        Role.USER: "Regular user with standard permissions",
        Role.GUEST: "Guest with minimal permissions",
    }
    
    @staticmethod
    def get_role_level(role: str) -> int:
        """
        Get numeric level for a role.
        
        Args:
            role: Role name
        
        Returns:
            Role level (higher = more permissions)
        """
        try:
            role_obj = Role(role)
            return RoleManager.ROLE_HIERARCHY.get(role_obj, 0)
        except ValueError:
            return 0
    
    @staticmethod
    def is_role_higher_or_equal(role1: str, role2: str) -> bool:
        """
        Check if role1 has equal or higher level than role2.
        
        Args:
            role1: First role
            role2: Second role
        
        Returns:
            True if role1 >= role2
        """
        return RoleManager.get_role_level(role1) >= RoleManager.get_role_level(role2)
    
    @staticmethod
    def get_all_roles() -> List[str]:
        """Get all available roles."""
        return [r.value for r in Role]
    
    @staticmethod
    def get_role_description(role: str) -> str:
        """Get description for a role."""
        try:
            role_obj = Role(role)
            return RoleManager.ROLE_DESCRIPTIONS.get(role_obj, "Unknown role")
        except ValueError:
            return "Unknown role"

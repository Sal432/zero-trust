# backend/authorization/permissions.py
"""Permission definitions and management."""

from typing import List, Set


class Permissions:
    """Permission constants."""
    
    # Resource permissions
    USER_READ = "user:read"
    USER_WRITE = "user:write"
    USER_DELETE = "user:delete"
    USER_MANAGE = "user:manage"
    
    # Device permissions
    DEVICE_READ = "device:read"
    DEVICE_WRITE = "device:write"
    DEVICE_DELETE = "device:delete"
    DEVICE_MANAGE = "device:manage"
    
    # Data permissions
    DATA_READ = "data:read"
    DATA_WRITE = "data:write"
    DATA_DELETE = "data:delete"
    DATA_EXPORT = "data:export"
    
    # Admin permissions
    ADMIN_READ = "admin:read"
    ADMIN_WRITE = "admin:write"
    AUDIT_READ = "audit:read"
    POLICY_MANAGE = "policy:manage"
    SYSTEM_MANAGE = "system:manage"


class PermissionManager:
    """Manage permissions."""
    
    # Permission matrix: role -> [permissions]
    ROLE_PERMISSIONS = {
        "admin": [
            Permissions.USER_READ,
            Permissions.USER_WRITE,
            Permissions.USER_DELETE,
            Permissions.USER_MANAGE,
            Permissions.DEVICE_READ,
            Permissions.DEVICE_WRITE,
            Permissions.DEVICE_DELETE,
            Permissions.DEVICE_MANAGE,
            Permissions.DATA_READ,
            Permissions.DATA_WRITE,
            Permissions.DATA_DELETE,
            Permissions.DATA_EXPORT,
            Permissions.ADMIN_READ,
            Permissions.ADMIN_WRITE,
            Permissions.AUDIT_READ,
            Permissions.POLICY_MANAGE,
            Permissions.SYSTEM_MANAGE,
        ],
        "manager": [
            Permissions.USER_READ,
            Permissions.DEVICE_READ,
            Permissions.DATA_READ,
            Permissions.DATA_WRITE,
            Permissions.AUDIT_READ,
        ],
        "user": [
            Permissions.USER_READ,  # Own profile only (enforced separately)
            Permissions.DEVICE_READ,  # Own devices only
            Permissions.DEVICE_WRITE,  # Own devices only
            Permissions.DATA_READ,  # Own data only
        ],
        "guest": [
            Permissions.USER_READ,  # Limited public profile
        ],
    }
    
    @staticmethod
    def has_permission(role: str, permission: str) -> bool:
        """
        Check if role has permission.
        
        Args:
            role: Role name
            permission: Permission string
        
        Returns:
            True if role has permission
        """
        permissions = PermissionManager.ROLE_PERMISSIONS.get(role, [])
        return permission in permissions
    
    @staticmethod
    def get_role_permissions(role: str) -> Set[str]:
        """
        Get all permissions for a role.
        
        Args:
            role: Role name
        
        Returns:
            Set of permissions
        """
        return set(PermissionManager.ROLE_PERMISSIONS.get(role, []))
    
    @staticmethod
    def add_permission(role: str, permission: str) -> bool:
        """
        Add permission to role (runtime modification).
        
        Args:
            role: Role name
            permission: Permission to add
        
        Returns:
            True if added
        """
        if role in PermissionManager.ROLE_PERMISSIONS:
            if permission not in PermissionManager.ROLE_PERMISSIONS[role]:
                PermissionManager.ROLE_PERMISSIONS[role].append(permission)
                return True
        return False
    
    @staticmethod
    def remove_permission(role: str, permission: str) -> bool:
        """
        Remove permission from role (runtime modification).
        
        Args:
            role: Role name
            permission: Permission to remove
        
        Returns:
            True if removed
        """
        if role in PermissionManager.ROLE_PERMISSIONS:
            if permission in PermissionManager.ROLE_PERMISSIONS[role]:
                PermissionManager.ROLE_PERMISSIONS[role].remove(permission)
                return True
        return False

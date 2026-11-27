"""Security helpers: RBAC decorators, input validators, and audit logging."""

from __future__ import annotations

import ipaddress
import re
from functools import wraps
from typing import Iterable

from flask import jsonify, request
from flask_jwt_extended import get_jwt_identity, verify_jwt_in_request

from app.extensions import db
from app.models import AuditLog, User

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,40}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
RULE_CODE_RE = re.compile(r"^[A-Z0-9_-]{3,40}$")


def get_current_user() -> User | None:
    """Return the authenticated active User for the current JWT."""
    identity = get_jwt_identity()
    if identity is None:
        return None
    try:
        user_id = int(identity)
    except (TypeError, ValueError):
        return None
    user = db.session.get(User, user_id)
    if user and user.is_active:
        return user
    return None


def roles_required(*allowed_roles: str):
    """Decorator enforcing JWT authentication and role membership."""

    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            verify_jwt_in_request()
            user = get_current_user()
            if not user:
                return jsonify({"error": "Authentication required or user inactive"}), 401
            if allowed_roles and user.role not in allowed_roles:
                record_audit_log(
                    action="ACCESS_DENIED",
                    resource_type="endpoint",
                    resource_id=request.path,
                    details=f"Role {user.role} attempted access requiring {allowed_roles}",
                    severity="WARNING",
                    user=user,
                )
                db.session.commit()
                return jsonify({"error": "Insufficient permissions for this action"}), 403
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def record_audit_log(
    action: str,
    resource_type: str = "system",
    resource_id: str | int | None = None,
    details: str = "",
    severity: str = "INFO",
    user: User | None = None,
) -> AuditLog:
    """Append an audit log entry to the current SQLAlchemy session."""
    if user is None:
        try:
            user = get_current_user()
        except RuntimeError:
            user = None

    remote_addr = None
    try:
        remote_addr = request.remote_addr
    except RuntimeError:
        remote_addr = None

    entry = AuditLog(
        user_id=user.id if user else None,
        username=user.username if user else "system",
        action=action[:120],
        resource_type=resource_type[:64],
        resource_id=str(resource_id)[:64] if resource_id is not None else None,
        details=details,
        ip_address=remote_addr,
        severity=severity,
    )
    db.session.add(entry)
    return entry


def validate_ip_address(ip_str: str) -> str:
    """Validate IPv4 or IPv6 address and return normalized string, or raise ValueError."""
    if not ip_str or not isinstance(ip_str, str):
        raise ValueError("IP address must be a non-empty string")
    parsed = ipaddress.ip_address(ip_str.strip())
    return str(parsed)


def validate_password_strength(password: str) -> tuple[bool, str]:
    """Validate password meets minimum security policy."""
    if not isinstance(password, str) or len(password) < 8:
        return False, "Password must be at least 8 characters long"
    if not any(c.isupper() for c in password):
        return False, "Password must include at least one uppercase letter"
    if not any(c.islower() for c in password):
        return False, "Password must include at least one lowercase letter"
    if not any(c.isdigit() for c in password):
        return False, "Password must include at least one digit"
    return True, ""


def parse_pagination(default_per_page: int = 25, max_per_page: int = 200) -> tuple[int, int]:
    """Safely parse page and per_page query parameters."""
    try:
        page = max(1, int(request.args.get("page", 1)))
    except ValueError:
        page = 1
    try:
        per_page = int(request.args.get("per_page", default_per_page))
        per_page = max(1, min(per_page, max_per_page))
    except ValueError:
        per_page = default_per_page
    return page, per_page


def validate_enum(value: str | None, allowed: Iterable[str], field_name: str) -> str:
    if value not in allowed:
        raise ValueError(f"Invalid {field_name}. Allowed: {', '.join(allowed)}")
    return value


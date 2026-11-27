"""Authentication and RBAC user management routes."""

from __future__ import annotations

from flask import Blueprint, jsonify, request
from flask_jwt_extended import create_access_token, jwt_required

from app.extensions import db
from app.models import User, VALID_ROLES, utc_now
from app.utils.security import (
    EMAIL_RE,
    USERNAME_RE,
    get_current_user,
    record_audit_log,
    roles_required,
    validate_password_strength,
)

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")
users_bp = Blueprint("users", __name__, url_prefix="/api/users")


@auth_bp.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    if not username or not password:
        return jsonify({"error": "Username and password are required"}), 400

    user = User.query.filter((User.username == username) | (User.email == username)).first()
    if not user or not user.check_password(password):
        record_audit_log(
            action="LOGIN_FAILED",
            resource_type="auth",
            details=f"Failed login attempt for identifier '{username}'",
            severity="WARNING",
        )
        db.session.commit()
        return jsonify({"error": "Invalid credentials"}), 401

    if not user.is_active:
        return jsonify({"error": "Account is disabled. Contact an administrator."}), 403

    user.last_login_at = utc_now()
    access_token = create_access_token(
        identity=str(user.id),
        additional_claims={"role": user.role, "username": user.username},
    )
    record_audit_log(
        action="LOGIN_SUCCESS",
        resource_type="auth",
        resource_id=user.id,
        details=f"User '{user.username}' ({user.role}) logged in",
        severity="INFO",
        user=user,
    )
    db.session.commit()
    return jsonify({"access_token": access_token, "user": user.to_dict()}), 200


@auth_bp.post("/logout")
@jwt_required()
def logout():
    user = get_current_user()
    if user:
        record_audit_log(
            action="LOGOUT",
            resource_type="auth",
            resource_id=user.id,
            details=f"User '{user.username}' logged out",
            severity="INFO",
            user=user,
        )
        db.session.commit()
    return jsonify({"message": "Logged out successfully"}), 200


@auth_bp.get("/me")
@jwt_required()
def me():
    user = get_current_user()
    if not user:
        return jsonify({"error": "User not found or inactive"}), 401
    return jsonify({"user": user.to_dict()}), 200


@auth_bp.post("/register")
@roles_required("ADMIN")
def register_user():
    """Admin-controlled user registration."""
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    role = (data.get("role") or "VIEWER").strip().upper()
    full_name = (data.get("full_name") or "").strip()

    if not USERNAME_RE.match(username):
        return jsonify({"error": "Username must be 3-40 alphanumeric/underscore/dot/hyphen characters"}), 400
    if not EMAIL_RE.match(email):
        return jsonify({"error": "Valid email address is required"}), 400
    if role not in VALID_ROLES:
        return jsonify({"error": f"Role must be one of {', '.join(VALID_ROLES)}"}), 400

    ok, msg = validate_password_strength(password)
    if not ok:
        return jsonify({"error": msg}), 400

    if User.query.filter((User.username == username) | (User.email == email)).first():
        return jsonify({"error": "Username or email already exists"}), 409

    new_user = User(
        username=username,
        email=email,
        role=role,
        full_name=full_name,
        is_active=True,
    )
    new_user.set_password(password)
    db.session.add(new_user)
    db.session.flush()

    record_audit_log(
        action="USER_CREATED",
        resource_type="user",
        resource_id=new_user.id,
        details=f"Created user '{new_user.username}' with role {new_user.role}",
        severity="INFO",
    )
    db.session.commit()
    return jsonify({"user": new_user.to_dict()}), 201


@users_bp.get("")
@roles_required("ADMIN")
def list_users():
    users = User.query.order_by(User.id.asc()).all()
    return jsonify({"users": [u.to_dict() for u in users]}), 200


@users_bp.patch("/<int:user_id>")
@roles_required("ADMIN")
def update_user(user_id: int):
    target = db.session.get(User, user_id)
    if not target:
        return jsonify({"error": "User not found"}), 404

    current = get_current_user()
    data = request.get_json(silent=True) or {}

    if "role" in data:
        role = str(data["role"]).strip().upper()
        if role not in VALID_ROLES:
            return jsonify({"error": f"Invalid role. Allowed: {', '.join(VALID_ROLES)}"}), 400
        if target.id == current.id and role != "ADMIN":
            return jsonify({"error": "Cannot demote your own active admin account"}), 400
        target.role = role

    if "is_active" in data:
        active = bool(data["is_active"])
        if target.id == current.id and not active:
            return jsonify({"error": "Cannot disable your own active admin account"}), 400
        target.is_active = active

    if "full_name" in data:
        target.full_name = str(data["full_name"]).strip()[:120]

    if "password" in data and data["password"]:
        ok, msg = validate_password_strength(str(data["password"]))
        if not ok:
            return jsonify({"error": msg}), 400
        target.set_password(str(data["password"]))

    record_audit_log(
        action="USER_UPDATED",
        resource_type="user",
        resource_id=target.id,
        details=f"Updated user '{target.username}' (role={target.role}, active={target.is_active})",
        severity="INFO",
    )
    db.session.commit()
    return jsonify({"user": target.to_dict()}), 200


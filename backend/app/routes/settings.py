"""System Settings & detection threshold configuration routes."""

from __future__ import annotations

from flask import Blueprint, jsonify, request
from flask_jwt_extended import jwt_required

from app.extensions import db
from app.models import SystemSetting
from app.utils.security import get_current_user, record_audit_log, roles_required

settings_bp = Blueprint("settings", __name__, url_prefix="/api/settings")


@settings_bp.get("")
@jwt_required()
def list_settings():
    items = SystemSetting.query.order_by(SystemSetting.category.asc(), SystemSetting.key.asc()).all()
    return jsonify({"settings": [s.to_dict() for s in items]}), 200


@settings_bp.patch("")
@roles_required("ADMIN")
def update_settings():
    data = request.get_json(silent=True) or {}
    updates = data.get("settings")
    if not isinstance(updates, dict) or not updates:
        return jsonify({"error": "Expected 'settings' object mapping keys to values"}), 400

    user = get_current_user()
    updated_keys = []
    for key, new_val in updates.items():
        row = SystemSetting.query.filter_by(key=key).first()
        if not row:
            continue
        if row.value_type == "int":
            try:
                int(new_val)
            except (TypeError, ValueError):
                return jsonify({"error": f"Setting '{key}' must be an integer"}), 400
        elif row.value_type == "float":
            try:
                float(new_val)
            except (TypeError, ValueError):
                return jsonify({"error": f"Setting '{key}' must be a number"}), 400
        elif row.value_type == "bool":
            new_val = "true" if str(new_val).lower() in ("true", "1", "yes") or new_val is True else "false"

        row.value = str(new_val)
        row.updated_by = user.id if user else None
        updated_keys.append(key)

    record_audit_log(
        action="SETTINGS_UPDATED",
        resource_type="system_settings",
        details=f"Updated keys: {', '.join(updated_keys)}",
        user=user,
    )
    db.session.commit()
    items = SystemSetting.query.order_by(SystemSetting.category.asc(), SystemSetting.key.asc()).all()
    return jsonify({"settings": [s.to_dict() for s in items]}), 200


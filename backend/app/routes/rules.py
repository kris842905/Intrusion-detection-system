"""Signature & heuristic detection rule management routes."""

from __future__ import annotations

import json
from flask import Blueprint, jsonify, request
from flask_jwt_extended import jwt_required

from app.extensions import db
from app.models import ALERT_SEVERITIES, DetectionRule
from app.utils.security import RULE_CODE_RE, record_audit_log, roles_required

rules_bp = Blueprint("rules", __name__, url_prefix="/api/rules")


@rules_bp.get("")
@jwt_required()
def list_rules():
    category = request.args.get("category")
    q = DetectionRule.query
    if category and category != "ALL":
        q = q.filter(DetectionRule.category == category)
    rules = q.order_by(DetectionRule.id.asc()).all()
    return jsonify({"rules": [r.to_dict() for r in rules]}), 200


@rules_bp.post("")
@roles_required("ADMIN")
def create_rule():
    data = request.get_json(silent=True) or {}
    rule_code = str(data.get("rule_code") or "").strip().upper()
    name = str(data.get("name") or "").strip()
    category = str(data.get("category") or "Signature Match").strip()
    description = str(data.get("description") or "").strip()
    severity = str(data.get("severity") or "Medium").strip()
    conditions = data.get("conditions")
    recommended_response = str(data.get("recommended_response") or "Investigate traffic matching rule.").strip()

    if not RULE_CODE_RE.match(rule_code):
        return jsonify({"error": "rule_code must be 3-40 uppercase alphanumeric/hyphen/underscore chars"}), 400
    if not name or not description:
        return jsonify({"error": "name and description are required"}), 400
    if severity not in ALERT_SEVERITIES:
        return jsonify({"error": f"severity must be one of {', '.join(ALERT_SEVERITIES)}"}), 400
    if not isinstance(conditions, dict) or not conditions:
        return jsonify({"error": "conditions must be a non-empty JSON object"}), 400
    if DetectionRule.query.filter_by(rule_code=rule_code).first():
        return jsonify({"error": "rule_code already exists"}), 409

    try:
        conf = float(data.get("confidence_base", 0.85))
        conf = max(0.1, min(1.0, conf))
    except (TypeError, ValueError):
        conf = 0.85

    rule = DetectionRule(
        rule_code=rule_code,
        name=name[:140],
        category=category[:64],
        description=description,
        condition_json=json.dumps(conditions),
        severity=severity,
        confidence_base=conf,
        recommended_response=recommended_response,
        enabled=bool(data.get("enabled", True)),
        is_builtin=False,
    )
    db.session.add(rule)
    db.session.flush()
    record_audit_log(
        action="RULE_CREATED",
        resource_type="detection_rule",
        resource_id=rule.id,
        details=f"Created rule {rule.rule_code}: {rule.name}",
    )
    db.session.commit()
    return jsonify({"rule": rule.to_dict()}), 201


@rules_bp.patch("/<int:rule_id>")
@roles_required("ADMIN")
def update_rule(rule_id: int):
    rule = db.session.get(DetectionRule, rule_id)
    if not rule:
        return jsonify({"error": "Detection rule not found"}), 404

    data = request.get_json(silent=True) or {}
    if "name" in data and str(data["name"]).strip():
        rule.name = str(data["name"]).strip()[:140]
    if "category" in data and str(data["category"]).strip():
        rule.category = str(data["category"]).strip()[:64]
    if "description" in data and str(data["description"]).strip():
        rule.description = str(data["description"]).strip()
    if "severity" in data:
        if data["severity"] not in ALERT_SEVERITIES:
            return jsonify({"error": "Invalid severity"}), 400
        rule.severity = data["severity"]
    if "enabled" in data:
        rule.enabled = bool(data["enabled"])
    if "recommended_response" in data:
        rule.recommended_response = str(data["recommended_response"]).strip()
    if "conditions" in data:
        if not isinstance(data["conditions"], dict):
            return jsonify({"error": "conditions must be a JSON object"}), 400
        rule.condition_json = json.dumps(data["conditions"])
    if "confidence_base" in data:
        try:
            rule.confidence_base = max(0.1, min(1.0, float(data["confidence_base"])))
        except (TypeError, ValueError):
            pass

    record_audit_log(
        action="RULE_UPDATED",
        resource_type="detection_rule",
        resource_id=rule.id,
        details=f"Updated rule {rule.rule_code} (enabled={rule.enabled}, severity={rule.severity})",
    )
    db.session.commit()
    return jsonify({"rule": rule.to_dict()}), 200


@rules_bp.delete("/<int:rule_id>")
@roles_required("ADMIN")
def delete_rule(rule_id: int):
    rule = db.session.get(DetectionRule, rule_id)
    if not rule:
        return jsonify({"error": "Detection rule not found"}), 404
    if rule.is_builtin:
        return jsonify({"error": "Built-in rules cannot be deleted; disable them instead."}), 400

    code = rule.rule_code
    db.session.delete(rule)
    record_audit_log(action="RULE_DELETED", resource_type="detection_rule", resource_id=rule_id, details=f"Deleted custom rule {code}")
    db.session.commit()
    return jsonify({"message": f"Rule {code} deleted"}), 200


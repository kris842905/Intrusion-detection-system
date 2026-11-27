"""Security Alert management, investigation details, notes, and auth-event ingestion routes."""

from __future__ import annotations

from datetime import datetime, timezone
from flask import Blueprint, jsonify, request
from flask_jwt_extended import jwt_required

from app.detection.engine import detection_engine
from app.extensions import db, socketio
from app.models import (
    ALERT_STATUSES,
    InvestigationNote,
    NetworkPacket,
    SecurityAlert,
    utc_now,
)
from app.utils.security import (
    get_current_user,
    parse_pagination,
    record_audit_log,
    roles_required,
    validate_ip_address,
)

alerts_bp = Blueprint("alerts", __name__, url_prefix="/api/alerts")


def _parse_dt(val: str | None) -> datetime | None:
    if not val:
        return None
    try:
        dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


@alerts_bp.get("")
@jwt_required()
def list_alerts():
    page, per_page = parse_pagination(default_per_page=25)
    severity = request.args.get("severity")
    status = request.args.get("status")
    category = request.args.get("category")
    ip_search = (request.args.get("ip") or "").strip()
    query_str = (request.args.get("q") or "").strip()
    date_from = _parse_dt(request.args.get("date_from"))
    date_to = _parse_dt(request.args.get("date_to"))

    q = SecurityAlert.query
    if severity and severity != "ALL":
        q = q.filter(SecurityAlert.severity == severity)
    if status and status != "ALL":
        q = q.filter(SecurityAlert.status == status)
    if category and category != "ALL":
        q = q.filter(SecurityAlert.attack_category == category)
    if ip_search:
        q = q.filter((SecurityAlert.src_ip.contains(ip_search)) | (SecurityAlert.dst_ip.contains(ip_search)))
    if query_str:
        q = q.filter(
            (SecurityAlert.title.ilike(f"%{query_str}%"))
            | (SecurityAlert.alert_uid.ilike(f"%{query_str}%"))
            | (SecurityAlert.src_ip.contains(query_str))
            | (SecurityAlert.dst_ip.contains(query_str))
            | (SecurityAlert.rule_name.ilike(f"%{query_str}%"))
        )
    if date_from:
        q = q.filter(SecurityAlert.last_seen >= date_from)
    if date_to:
        q = q.filter(SecurityAlert.last_seen <= date_to)

    pagination = q.order_by(SecurityAlert.last_seen.desc(), SecurityAlert.id.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    return jsonify({
        "alerts": [a.to_dict() for a in pagination.items],
        "total": pagination.total,
        "page": pagination.page,
        "pages": pagination.pages,
    }), 200


@alerts_bp.get("/<int:alert_id>")
@jwt_required()
def get_alert_detail(alert_id: int):
    alert = db.session.get(SecurityAlert, alert_id)
    if not alert:
        return jsonify({"error": "Alert not found"}), 404

    related_alerts = (
        SecurityAlert.query.filter(
            SecurityAlert.src_ip == alert.src_ip,
            SecurityAlert.id != alert.id,
        )
        .order_by(SecurityAlert.last_seen.desc())
        .limit(15)
        .all()
    )
    related_packets = (
        NetworkPacket.query.filter(NetworkPacket.src_ip == alert.src_ip)
        .order_by(NetworkPacket.timestamp.desc())
        .limit(25)
        .all()
    )
    return jsonify({
        "alert": alert.to_dict(include_notes=True),
        "related_alerts": [r.to_dict() for r in related_alerts],
        "related_packets": [p.to_dict() for p in related_packets],
    }), 200


@alerts_bp.patch("/<int:alert_id>/status")
@roles_required("ADMIN", "SECURITY_ANALYST")
def update_alert_status(alert_id: int):
    alert = db.session.get(SecurityAlert, alert_id)
    if not alert:
        return jsonify({"error": "Alert not found"}), 404

    data = request.get_json(silent=True) or {}
    new_status = data.get("status")
    note_text = (data.get("note") or "").strip()

    if new_status not in ALERT_STATUSES:
        return jsonify({"error": f"Invalid status. Allowed: {', '.join(ALERT_STATUSES)}"}), 400

    old_status = alert.status
    user = get_current_user()
    alert.status = new_status
    if new_status == "Acknowledged" and user:
        alert.acknowledged_by = user.id
    elif new_status in ("Resolved", "False Positive") and user:
        alert.resolved_by = user.id

    if note_text or old_status != new_status:
        db.session.add(
            InvestigationNote(
                alert_id=alert.id,
                author_id=user.id,
                note_text=note_text or f"Status transitioned from {old_status} to {new_status}.",
                status_change=f"{old_status} -> {new_status}",
            )
        )

    record_audit_log(
        action="ALERT_STATUS_UPDATED",
        resource_type="security_alert",
        resource_id=alert.id,
        details=f"Alert {alert.alert_uid} status changed {old_status} -> {new_status}",
        user=user,
    )
    db.session.commit()
    socketio.emit("alert_updated", alert.to_dict())
    return jsonify({"alert": alert.to_dict(include_notes=True)}), 200


@alerts_bp.post("/<int:alert_id>/notes")
@roles_required("ADMIN", "SECURITY_ANALYST")
def add_investigation_note(alert_id: int):
    alert = db.session.get(SecurityAlert, alert_id)
    if not alert:
        return jsonify({"error": "Alert not found"}), 404

    data = request.get_json(silent=True) or {}
    note_text = (data.get("note_text") or "").strip()
    if not note_text:
        return jsonify({"error": "note_text cannot be empty"}), 400

    user = get_current_user()
    note = InvestigationNote(
        alert_id=alert.id,
        author_id=user.id,
        note_text=note_text,
    )
    db.session.add(note)
    record_audit_log(
        action="ALERT_NOTE_ADDED",
        resource_type="security_alert",
        resource_id=alert.id,
        details=f"Added investigation note to {alert.alert_uid}",
        user=user,
    )
    db.session.commit()
    return jsonify({"note": note.to_dict(), "alert": alert.to_dict(include_notes=True)}), 201


@alerts_bp.post("/auth-event")
@roles_required("ADMIN", "SECURITY_ANALYST")
def ingest_auth_event():
    """
    Ingest an explicit authentication log event (or authorized test event)
    for legitimate Brute Force correlation without misclassifying regular TCP packets.
    """
    data = request.get_json(silent=True) or {}
    try:
        src_ip = validate_ip_address(data.get("src_ip", ""))
        dst_ip = validate_ip_address(data.get("dst_ip", "127.0.0.1"))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    event = {
        "timestamp": utc_now(),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "dst_port": int(data.get("dst_port", 22)),
        "service": str(data.get("service", "SSH"))[:32],
        "username": str(data.get("username", "unknown"))[:64],
        "success": bool(data.get("success", False)),
        "source": str(data.get("source", "AUTHORIZED_AUTH_LOG"))[:64],
    }

    res = detection_engine.evaluate_auth_event(event)
    db.session.commit()
    if res:
        alert_obj, is_new = res
        payload = alert_obj.to_dict()
        if is_new:
            socketio.emit("new_alert", payload)
        else:
            socketio.emit("alert_updated", payload)
        return jsonify({"alert_triggered": True, "is_new": is_new, "alert": payload}), 201

    return jsonify({"alert_triggered": False, "message": "Auth event recorded in correlation window"}), 200


"""Searchable security logs, packet logs, and CSV/JSON export routes."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from flask import Blueprint, Response, jsonify, request
from flask_jwt_extended import jwt_required

from app.models import AuditLog, NetworkPacket, SecurityAlert
from app.utils.security import parse_pagination, record_audit_log
from app.extensions import db

logs_bp = Blueprint("logs", __name__, url_prefix="/api/logs")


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


@logs_bp.get("/audit")
@jwt_required()
def list_audit_logs():
    page, per_page = parse_pagination(default_per_page=30, max_per_page=200)
    severity = request.args.get("severity")
    ip_filter = (request.args.get("ip") or "").strip()
    q_str = (request.args.get("q") or "").strip()
    date_from = _parse_dt(request.args.get("date_from"))
    date_to = _parse_dt(request.args.get("date_to"))

    q = AuditLog.query
    if severity and severity != "ALL":
        q = q.filter(AuditLog.severity == severity.upper())
    if ip_filter:
        q = q.filter(AuditLog.ip_address.contains(ip_filter))
    if q_str:
        q = q.filter(
            (AuditLog.action.ilike(f"%{q_str}%"))
            | (AuditLog.details.ilike(f"%{q_str}%"))
            | (AuditLog.username.ilike(f"%{q_str}%"))
        )
    if date_from:
        q = q.filter(AuditLog.created_at >= date_from)
    if date_to:
        q = q.filter(AuditLog.created_at <= date_to)

    pagination = q.order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    return jsonify({
        "logs": [entry.to_dict() for entry in pagination.items],
        "total": pagination.total,
        "page": pagination.page,
        "pages": pagination.pages,
    }), 200


@logs_bp.get("/export")
@jwt_required()
def export_logs():
    log_type = request.args.get("type", "alerts").lower()  # alerts | audit | packets
    fmt = request.args.get("format", "json").lower()  # json | csv
    severity = request.args.get("severity")
    ip_filter = (request.args.get("ip") or "").strip()

    rows: list[dict] = []
    if log_type == "audit":
        q = AuditLog.query
        if severity and severity != "ALL":
            q = q.filter(AuditLog.severity == severity.upper())
        if ip_filter:
            q = q.filter(AuditLog.ip_address.contains(ip_filter))
        rows = [r.to_dict() for r in q.order_by(AuditLog.created_at.desc()).limit(1000).all()]
    elif log_type == "packets":
        q = NetworkPacket.query
        if ip_filter:
            q = q.filter((NetworkPacket.src_ip.contains(ip_filter)) | (NetworkPacket.dst_ip.contains(ip_filter)))
        rows = [r.to_dict() for r in q.order_by(NetworkPacket.timestamp.desc()).limit(1000).all()]
    else:
        q = SecurityAlert.query
        if severity and severity != "ALL":
            q = q.filter(SecurityAlert.severity == severity)
        if ip_filter:
            q = q.filter((SecurityAlert.src_ip.contains(ip_filter)) | (SecurityAlert.dst_ip.contains(ip_filter)))
        rows = [r.to_dict() for r in q.order_by(SecurityAlert.last_seen.desc()).limit(1000).all()]

    record_audit_log(action="LOGS_EXPORTED", resource_type=log_type, details=f"Exported {len(rows)} rows as {fmt.upper()}")
    db.session.commit()

    if fmt == "csv":
        buf = io.StringIO()
        if rows:
            headers = list(rows[0].keys())
            writer = csv.DictWriter(buf, fieldnames=headers)
            writer.writeheader()
            for r in rows:
                flat = {k: (json.dumps(v) if isinstance(v, (dict, list)) else v) for k, v in r.items()}
                writer.writerow(flat)
        return Response(
            buf.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": f"attachment; filename=nids_{log_type}_logs.csv"},
        )

    return Response(
        json.dumps({"type": log_type, "count": len(rows), "records": rows}, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": f"attachment; filename=nids_{log_type}_logs.json"},
    )


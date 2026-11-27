"""Controlled Firewall & Prevention management routes (detection-only by default)."""

from __future__ import annotations

import ipaddress
import platform
import requests
from flask import Blueprint, current_app, jsonify, request
from flask_jwt_extended import jwt_required

from app.extensions import db
from app.models import SuspiciousIP, SystemSetting, utc_now
from app.utils.security import get_current_user, record_audit_log, roles_required, validate_ip_address

prevention_bp = Blueprint("prevention", __name__, url_prefix="/api/prevention")


def _build_firewall_commands(ip_addr: str) -> tuple[str, str]:
    sys_name = platform.system().lower()
    if sys_name == "windows":
        proposed = f'netsh advfirewall firewall add rule name="SentinelNIDS_Block_{ip_addr}" dir=in action=block remoteip={ip_addr}'
        rollback = f'netsh advfirewall firewall delete rule name="SentinelNIDS_Block_{ip_addr}"'
    else:
        proposed = f"sudo ufw deny from {ip_addr} to any"
        rollback = f"sudo ufw delete deny from {ip_addr} to any"
    return proposed, rollback


@prevention_bp.get("/ips")
@jwt_required()
def list_ips():
    list_type = request.args.get("list_type")
    q = SuspiciousIP.query
    if list_type and list_type != "ALL":
        q = q.filter(SuspiciousIP.list_type == list_type.upper())
    items = q.order_by(SuspiciousIP.last_seen.desc()).all()

    mode_setting = SystemSetting.query.filter_by(key="prevention_mode").first()
    mode = mode_setting.parsed_value() if mode_setting else "detection_only"
    return jsonify({
        "ips": [i.to_dict() for i in items],
        "prevention_mode": mode,
        "auto_firewall_enabled": False,
        "safety_notice": "Detection-only mode is active by default. OS firewall rules are never modified automatically without explicit administrator execution.",
    }), 200


@prevention_bp.post("/ips")
@roles_required("ADMIN", "SECURITY_ANALYST")
def add_or_update_ip():
    data = request.get_json(silent=True) or {}
    try:
        ip_addr = validate_ip_address(data.get("ip_address", ""))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    list_type = str(data.get("list_type", "WATCHLIST")).upper()
    if list_type not in ("BLOCKLIST", "ALLOWLIST", "WATCHLIST"):
        return jsonify({"error": "list_type must be BLOCKLIST, ALLOWLIST, or WATCHLIST"}), 400

    threat_level = str(data.get("threat_level", "Medium"))
    reason = str(data.get("reason", "Manual analyst classification")).strip()
    proposed, rollback = _build_firewall_commands(ip_addr)

    entry = SuspiciousIP.query.filter_by(ip_address=ip_addr).first()
    if entry:
        entry.list_type = list_type
        entry.threat_level = threat_level
        entry.reason = reason or entry.reason
        entry.last_seen = utc_now()
        entry.proposed_command = proposed
        entry.rollback_command = rollback
        if list_type == "ALLOWLIST":
            entry.prevention_status = "ALLOWLISTED"
    else:
        entry = SuspiciousIP(
            ip_address=ip_addr,
            list_type=list_type,
            threat_level=threat_level,
            reason=reason,
            source="MANUAL",
            prevention_status="ALLOWLISTED" if list_type == "ALLOWLIST" else "PENDING_APPROVAL",
            proposed_command=proposed,
            rollback_command=rollback,
        )
        db.session.add(entry)

    record_audit_log(
        action="IP_LIST_UPDATED",
        resource_type="suspicious_ip",
        resource_id=ip_addr,
        details=f"Added/updated {ip_addr} on {list_type}: {reason}",
    )
    db.session.commit()
    return jsonify({"ip_entry": entry.to_dict()}), 201


@prevention_bp.post("/ips/<int:ip_id>/approve-block")
@roles_required("ADMIN")
def approve_block(ip_id: int):
    """
    Requires explicit ADMIN approval. Marks IP as BLOCKLIST + BLOCKED_SIMULATED
    and returns exact OS firewall command + rollback instructions without executing
    unsolicited OS-level firewall mutations.
    """
    entry = db.session.get(SuspiciousIP, ip_id)
    if not entry:
        return jsonify({"error": "IP record not found"}), 404

    data = request.get_json(silent=True) or {}
    if not data.get("explicit_admin_approval", False):
        return jsonify({"error": "explicit_admin_approval=true is required to approve containment."}), 400

    user = get_current_user()
    proposed, rollback = _build_firewall_commands(entry.ip_address)
    entry.list_type = "BLOCKLIST"
    entry.prevention_status = "BLOCKED_SIMULATED"
    entry.proposed_command = proposed
    entry.rollback_command = rollback
    entry.approved_by = user.id if user else None
    entry.approved_at = utc_now()

    record_audit_log(
        action="PREVENTION_BLOCK_APPROVED",
        resource_type="suspicious_ip",
        resource_id=entry.ip_address,
        details=f"Admin approved block for {entry.ip_address}. Proposed command: {proposed}",
        severity="WARNING",
        user=user,
    )
    db.session.commit()
    return jsonify({
        "message": f"Containment policy approved for {entry.ip_address} (logical NIDS blocklist active; run proposed OS command manually if host-level drop is desired).",
        "ip_entry": entry.to_dict(),
        "proposed_os_command": proposed,
        "rollback_instructions": rollback,
    }), 200


@prevention_bp.post("/ips/<int:ip_id>/unblock")
@roles_required("ADMIN")
def unblock_ip(ip_id: int):
    entry = db.session.get(SuspiciousIP, ip_id)
    if not entry:
        return jsonify({"error": "IP record not found"}), 404

    user = get_current_user()
    entry.list_type = "WATCHLIST"
    entry.prevention_status = "UNBLOCKED"
    record_audit_log(
        action="PREVENTION_UNBLOCKED",
        resource_type="suspicious_ip",
        resource_id=entry.ip_address,
        details=f"Admin unblocked {entry.ip_address}",
        user=user,
    )
    db.session.commit()
    return jsonify({"message": f"Unblocked {entry.ip_address}", "ip_entry": entry.to_dict()}), 200


@prevention_bp.delete("/ips/<int:ip_id>")
@roles_required("ADMIN")
def delete_ip(ip_id: int):
    entry = db.session.get(SuspiciousIP, ip_id)
    if not entry:
        return jsonify({"error": "IP record not found"}), 404
    ip_addr = entry.ip_address
    db.session.delete(entry)
    record_audit_log(action="IP_ENTRY_DELETED", resource_type="suspicious_ip", resource_id=ip_addr)
    db.session.commit()
    return jsonify({"message": f"Removed {ip_addr}"}), 200


@prevention_bp.get("/geoip/<ip_addr>")
@jwt_required()
def lookup_geoip(ip_addr: str):
    """Optional external GeoIP lookup (disabled unless GEOIP_ENABLED is true)."""
    try:
        parsed = ipaddress.ip_address(ip_addr.strip())
    except ValueError:
        return jsonify({"error": "Invalid IP address"}), 400

    if parsed.is_private or parsed.is_loopback:
        return jsonify({
            "ip": str(parsed),
            "is_private": True,
            "country": "Private / Local Network",
            "city": "Internal LAN",
            "org": "RFC1918 / Loopback",
        }), 200

    geoip_setting = SystemSetting.query.filter_by(key="geoip_enabled").first()
    enabled = geoip_setting.parsed_value() if geoip_setting else current_app.config.get("GEOIP_ENABLED", False)
    if not enabled:
        return jsonify({
            "ip": str(parsed),
            "enabled": False,
            "message": "External GeoIP provider is disabled. Enable 'geoip_enabled' in System Settings to perform external lookups.",
        }), 200

    url = current_app.config["GEOIP_PROVIDER_URL"].format(ip=str(parsed))
    try:
        resp = requests.get(url, timeout=4)
        resp.raise_for_status()
        data = resp.json()
        return jsonify({
            "ip": str(parsed),
            "enabled": True,
            "country": data.get("country_name") or data.get("country"),
            "city": data.get("city"),
            "org": data.get("org"),
            "latitude": data.get("latitude"),
            "longitude": data.get("longitude"),
        }), 200
    except Exception as exc:
        return jsonify({"ip": str(parsed), "enabled": True, "error": f"GeoIP lookup failed: {exc}"}), 502


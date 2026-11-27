"""Packet capture, PCAP upload/analysis, sessions, packets, and network flows routes."""

from __future__ import annotations

import os
import uuid
from flask import Blueprint, current_app, jsonify, request
from flask_jwt_extended import jwt_required
from werkzeug.utils import secure_filename

from app.extensions import db
from app.models import MonitoringSession, NetworkPacket, NetworkSession
from app.packet_capture.manager import capture_manager
from app.packet_capture.parser import list_network_interfaces
from app.utils.security import get_current_user, parse_pagination, roles_required

monitoring_bp = Blueprint("monitoring", __name__, url_prefix="/api/monitoring")


@monitoring_bp.get("/interfaces")
@jwt_required()
def get_interfaces():
    return jsonify(list_network_interfaces()), 200


@monitoring_bp.get("/status")
@jwt_required()
def get_status():
    return jsonify(capture_manager.get_status()), 200


@monitoring_bp.post("/start")
@roles_required("ADMIN", "SECURITY_ANALYST")
def start_monitoring():
    data = request.get_json(silent=True) or {}
    mode = str(data.get("mode", "SIMULATION")).strip().upper()
    interface_name = str(data.get("interface_name", "")).strip()
    scenario = str(data.get("scenario", "mixed_soc_drill")).strip()
    try:
        packet_limit = max(10, min(int(data.get("packet_limit", current_app.config["CAPTURE_DEFAULT_PACKET_LIMIT"])), 50000))
    except (TypeError, ValueError):
        return jsonify({"error": "packet_limit must be an integer"}), 400

    user = get_current_user()
    user_id = user.id if user else None

    if mode == "SIMULATION":
        session = capture_manager.start_simulation(
            user_id=user_id,
            scenario=scenario,
            packet_limit=packet_limit,
        )
        return jsonify({"message": "Simulation monitoring started", "session": session.to_dict()}), 201

    if mode == "LIVE":
        if not data.get("authorized_consent", False):
            return jsonify({"error": "Explicit authorization confirmation is required before starting live packet capture."}), 400
        try:
            session = capture_manager.start_live_capture(
                user_id=user_id,
                interface_name=interface_name,
                packet_limit=packet_limit,
            )
            return jsonify({"message": "Live packet capture started", "session": session.to_dict()}), 201
        except RuntimeError as exc:
            return jsonify({"error": str(exc), "fallback_hint": "Use SIMULATION or PCAP mode when live capture privileges/drivers are unavailable."}), 400

    return jsonify({"error": "Invalid mode. Choose SIMULATION or LIVE."}), 400


@monitoring_bp.post("/pause")
@roles_required("ADMIN", "SECURITY_ANALYST")
def pause_monitoring():
    session = capture_manager.pause_active_session()
    if not session:
        return jsonify({"error": "No active running monitoring session"}), 404
    return jsonify({"message": "Monitoring paused", "session": session.to_dict()}), 200


@monitoring_bp.post("/resume")
@roles_required("ADMIN", "SECURITY_ANALYST")
def resume_monitoring():
    session = capture_manager.resume_active_session()
    if not session:
        return jsonify({"error": "No paused monitoring session"}), 404
    return jsonify({"message": "Monitoring resumed", "session": session.to_dict()}), 200


@monitoring_bp.post("/stop")
@roles_required("ADMIN", "SECURITY_ANALYST")
def stop_monitoring():
    user = get_current_user()
    session = capture_manager.stop_active_session(user_id=user.id if user else None)
    if not session:
        return jsonify({"message": "No active monitoring session to stop", "session": None}), 200
    return jsonify({"message": "Monitoring stopped safely", "session": session.to_dict()}), 200


@monitoring_bp.post("/pcap")
@roles_required("ADMIN", "SECURITY_ANALYST")
def upload_and_analyze_pcap():
    if "file" not in request.files:
        return jsonify({"error": "No PCAP file uploaded (expected form field 'file')"}), 400
    file_obj = request.files["file"]
    if not file_obj or not file_obj.filename:
        return jsonify({"error": "Empty file selection"}), 400

    safe_name = secure_filename(file_obj.filename)
    if not safe_name.lower().endswith((".pcap", ".pcapng", ".cap")):
        return jsonify({"error": "Unsupported file extension. Upload .pcap, .pcapng, or .cap files."}), 400

    upload_dir = current_app.config["UPLOAD_FOLDER"]
    os.makedirs(upload_dir, exist_ok=True)
    stored_name = f"{uuid.uuid4().hex[:8]}_{safe_name}"
    dest_path = os.path.join(upload_dir, stored_name)
    file_obj.save(dest_path)

    user = get_current_user()
    try:
        result = capture_manager.analyze_pcap(
            user_id=user.id if user else None,
            filepath=dest_path,
            filename=safe_name,
            packet_limit=current_app.config["CAPTURE_DEFAULT_PACKET_LIMIT"],
        )
        return jsonify(result), 201
    except Exception as exc:
        return jsonify({"error": f"Failed to parse PCAP file: {exc}"}), 400


@monitoring_bp.get("/sessions")
@jwt_required()
def list_sessions():
    page, per_page = parse_pagination(default_per_page=20)
    mode = request.args.get("mode")
    q = MonitoringSession.query
    if mode:
        q = q.filter(MonitoringSession.mode == mode.upper())
    pagination = q.order_by(MonitoringSession.started_at.desc()).paginate(page=page, per_page=per_page, error_out=False)
    return jsonify({
        "sessions": [s.to_dict() for s in pagination.items],
        "total": pagination.total,
        "page": pagination.page,
        "pages": pagination.pages,
    }), 200


@monitoring_bp.get("/packets")
@jwt_required()
def list_packets():
    page, per_page = parse_pagination(default_per_page=50, max_per_page=200)
    protocol = request.args.get("protocol")
    ip_filter = (request.args.get("ip") or "").strip()
    suspicious = request.args.get("suspicious")
    session_id = request.args.get("session_id")

    q = NetworkPacket.query
    if protocol and protocol.upper() != "ALL":
        q = q.filter(NetworkPacket.protocol == protocol.upper())
    if ip_filter:
        q = q.filter((NetworkPacket.src_ip.contains(ip_filter)) | (NetworkPacket.dst_ip.contains(ip_filter)))
    if suspicious in ("true", "1", "yes"):
        q = q.filter(NetworkPacket.is_suspicious.is_(True))
    if session_id:
        try:
            q = q.filter(NetworkPacket.session_id == int(session_id))
        except ValueError:
            pass

    pagination = q.order_by(NetworkPacket.timestamp.desc(), NetworkPacket.id.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    return jsonify({
        "packets": [p.to_dict() for p in pagination.items],
        "total": pagination.total,
        "page": pagination.page,
        "pages": pagination.pages,
    }), 200


@monitoring_bp.get("/flows")
@jwt_required()
def list_flows():
    page, per_page = parse_pagination(default_per_page=25)
    ip_filter = (request.args.get("ip") or "").strip()
    q = NetworkSession.query
    if ip_filter:
        q = q.filter((NetworkSession.src_ip.contains(ip_filter)) | (NetworkSession.dst_ip.contains(ip_filter)))
    pagination = q.order_by(NetworkSession.byte_count.desc(), NetworkSession.last_seen.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    return jsonify({
        "flows": [f.to_dict() for f in pagination.items],
        "total": pagination.total,
        "page": pagination.page,
        "pages": pagination.pages,
    }), 200


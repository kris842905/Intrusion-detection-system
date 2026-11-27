"""Real-time SOC Dashboard analytics and system health routes."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from flask import Blueprint, current_app, jsonify
from flask_jwt_extended import jwt_required
from sqlalchemy import func, text

from app.extensions import db
from app.models import (
    DetectionRule,
    ModelPrediction,
    MonitoringSession,
    NetworkPacket,
    NetworkSession,
    SecurityAlert,
    SuspiciousIP,
    utc_now,
)
from app.packet_capture.manager import capture_manager

dashboard_bp = Blueprint("dashboard", __name__, url_prefix="/api/dashboard")


@dashboard_bp.get("/overview")
@jwt_required()
def get_overview():
    total_packets = NetworkPacket.query.count()
    total_connections = NetworkSession.query.count()
    total_threats = SecurityAlert.query.count()

    sev_rows = (
        db.session.query(SecurityAlert.severity, func.count(SecurityAlert.id))
        .group_by(SecurityAlert.severity)
        .all()
    )
    sev_map = {sev: cnt for sev, cnt in sev_rows}

    cat_rows = (
        db.session.query(SecurityAlert.attack_category, func.count(SecurityAlert.id))
        .group_by(SecurityAlert.attack_category)
        .all()
    )
    category_distribution = {cat: cnt for cat, cnt in cat_rows}

    proto_rows = (
        db.session.query(NetworkPacket.protocol, func.count(NetworkPacket.id))
        .group_by(NetworkPacket.protocol)
        .all()
    )
    protocol_distribution = {proto: cnt for proto, cnt in proto_rows}

    # Recent packets for real-time traffic trend (last 200 packets grouped by minute or second bucket)
    recent_packets = (
        NetworkPacket.query.order_by(NetworkPacket.timestamp.desc(), NetworkPacket.id.desc())
        .limit(400)
        .all()
    )
    traffic_buckets: dict[str, dict[str, int]] = defaultdict(
        lambda: {"inbound": 0, "outbound": 0, "internal": 0, "tcp": 0, "udp": 0, "icmp": 0, "bytes": 0, "packets": 0}
    )
    for pkt in reversed(recent_packets):
        ts = pkt.timestamp or utc_now()
        bucket = ts.strftime("%H:%M:%S") if len(recent_packets) <= 120 else ts.strftime("%H:%M")
        entry = traffic_buckets[bucket]
        entry["packets"] += 1
        entry["bytes"] += pkt.packet_size
        if pkt.direction == "INBOUND":
            entry["inbound"] += 1
        elif pkt.direction == "OUTBOUND":
            entry["outbound"] += 1
        else:
            entry["internal"] += 1

        if pkt.protocol == "TCP":
            entry["tcp"] += 1
        elif pkt.protocol == "UDP":
            entry["udp"] += 1
        elif pkt.protocol == "ICMP":
            entry["icmp"] += 1

    traffic_timeline = [
        {"label": label, **vals} for label, vals in list(traffic_buckets.items())[-24:]
    ]

    # Threat detection over time
    recent_alerts = SecurityAlert.query.order_by(SecurityAlert.last_seen.desc()).limit(250).all()
    threat_buckets: Counter[str] = Counter()
    for alert in reversed(recent_alerts):
        ts = alert.last_seen or utc_now()
        threat_buckets[ts.strftime("%m-%d %H:%M")] += 1
    threat_timeline = [{"label": k, "count": v} for k, v in list(threat_buckets.items())[-20:]]

    # Top suspicious source IPs
    top_ip_rows = (
        db.session.query(SecurityAlert.src_ip, func.count(SecurityAlert.id).label("cnt"))
        .group_by(SecurityAlert.src_ip)
        .order_by(func.count(SecurityAlert.id).desc())
        .limit(8)
        .all()
    )
    top_suspicious_ips = [{"ip": ip, "count": cnt} for ip, cnt in top_ip_rows]

    # Most targeted destination ports
    top_port_rows = (
        db.session.query(SecurityAlert.dst_port, func.count(SecurityAlert.id).label("cnt"))
        .filter(SecurityAlert.dst_port.isnot(None))
        .group_by(SecurityAlert.dst_port)
        .order_by(func.count(SecurityAlert.id).desc())
        .limit(8)
        .all()
    )
    top_targeted_ports = [{"port": port, "count": cnt} for port, cnt in top_port_rows]

    # Top talkers by bytes
    top_talker_rows = (
        db.session.query(NetworkSession.src_ip, func.sum(NetworkSession.byte_count).label("total_bytes"), func.sum(NetworkSession.packet_count).label("total_packets"))
        .group_by(NetworkSession.src_ip)
        .order_by(func.sum(NetworkSession.byte_count).desc())
        .limit(6)
        .all()
    )
    top_talkers = [
        {"ip": ip, "bytes": int(b or 0), "packets": int(p or 0)}
        for ip, b, p in top_talker_rows
    ]

    # System status
    db_ok = True
    try:
        db.session.execute(text("SELECT 1"))
    except Exception:
        db_ok = False

    capture_status = capture_manager.get_status()
    ml_manager = current_app.extensions.get("ml_manager")
    latest_session = MonitoringSession.query.order_by(MonitoringSession.started_at.desc()).first()
    last_packet = NetworkPacket.query.order_by(NetworkPacket.timestamp.desc()).first()

    last_update = None
    if last_packet and last_packet.timestamp:
        last_update = last_packet.timestamp.isoformat()
    elif latest_session and latest_session.started_at:
        last_update = latest_session.started_at.isoformat()

    return jsonify({
        "cards": {
            "total_packets": total_packets,
            "total_connections": total_connections,
            "total_threats": total_threats,
            "critical_threats": sev_map.get("Critical", 0),
            "high_threats": sev_map.get("High", 0),
            "medium_threats": sev_map.get("Medium", 0),
            "low_threats": sev_map.get("Low", 0),
            "info_threats": sev_map.get("Informational", 0),
            "active_monitoring": capture_status["active"],
            "monitoring_mode": capture_status["active_session"]["mode"] if capture_status["active_session"] else "IDLE",
            "monitoring_paused": capture_status["paused"],
        },
        "traffic_timeline": traffic_timeline,
        "protocol_distribution": protocol_distribution,
        "threat_timeline": threat_timeline,
        "attack_category_distribution": category_distribution,
        "severity_distribution": sev_map,
        "top_suspicious_ips": top_suspicious_ips,
        "top_targeted_ports": top_targeted_ports,
        "top_talkers": top_talkers,
        "system_status": {
            "backend": "ONLINE",
            "database": "CONNECTED" if db_ok else "ERROR",
            "packet_capture": "PAUSED" if capture_status["paused"] else ("ACTIVE" if capture_status["active"] else "IDLE"),
            "live_capture_supported": capture_status["live_capture_supported"],
            "detection_engine": f"ACTIVE ({DetectionRule.query.filter_by(enabled=True).count()} rules)",
            "ml_model": "READY" if (ml_manager and ml_manager.is_ready()) else "UNTRAINED",
            "ml_predictions_count": ModelPrediction.query.count(),
            "blocklisted_ips_count": SuspiciousIP.query.filter_by(list_type="BLOCKLIST").count(),
            "last_update": last_update,
        },
    }), 200


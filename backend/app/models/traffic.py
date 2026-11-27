"""Network monitoring sessions, packets metadata, and aggregated network sessions."""

from __future__ import annotations

from app.extensions import db
from app.models.user import utc_now


class MonitoringSession(db.Model):
    """Tracks live capture, PCAP analysis, or simulation monitoring sessions."""

    __tablename__ = "monitoring_sessions"

    id = db.Column(db.Integer, primary_key=True)
    mode = db.Column(db.String(24), nullable=False, index=True)  # LIVE, PCAP, SIMULATION
    interface_name = db.Column(db.String(160), nullable=True)
    pcap_filename = db.Column(db.String(255), nullable=True)
    status = db.Column(db.String(24), nullable=False, default="RUNNING", index=True)  # RUNNING, PAUSED, STOPPED, COMPLETED, ERROR
    started_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True, index=True)
    started_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, index=True)
    paused_at = db.Column(db.DateTime(timezone=True), nullable=True)
    ended_at = db.Column(db.DateTime(timezone=True), nullable=True)
    packets_captured = db.Column(db.Integer, nullable=False, default=0)
    alerts_generated = db.Column(db.Integer, nullable=False, default=0)
    packet_limit = db.Column(db.Integer, nullable=False, default=5000)
    notes = db.Column(db.Text, nullable=True)

    started_by_user = db.relationship("User", back_populates="monitoring_sessions")
    packets = db.relationship("NetworkPacket", back_populates="monitoring_session", lazy="dynamic", cascade="all, delete-orphan")
    network_sessions = db.relationship("NetworkSession", back_populates="monitoring_session", lazy="dynamic", cascade="all, delete-orphan")
    alerts = db.relationship("SecurityAlert", back_populates="monitoring_session", lazy="dynamic")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "mode": self.mode,
            "interface_name": self.interface_name,
            "pcap_filename": self.pcap_filename,
            "status": self.status,
            "started_by": self.started_by,
            "started_by_username": self.started_by_user.username if self.started_by_user else None,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "paused_at": self.paused_at.isoformat() if self.paused_at else None,
            "ended_at": self.ended_at.isoformat() if self.ended_at else None,
            "packets_captured": self.packets_captured,
            "alerts_generated": self.alerts_generated,
            "packet_limit": self.packet_limit,
            "notes": self.notes,
        }


class NetworkPacket(db.Model):
    """Stores packet metadata ONLY (never sensitive application payloads)."""

    __tablename__ = "network_packets"

    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.Integer, db.ForeignKey("monitoring_sessions.id"), nullable=True, index=True)
    timestamp = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, index=True)
    src_ip = db.Column(db.String(64), nullable=False, index=True)
    dst_ip = db.Column(db.String(64), nullable=False, index=True)
    src_port = db.Column(db.Integer, nullable=True)
    dst_port = db.Column(db.Integer, nullable=True, index=True)
    protocol = db.Column(db.String(16), nullable=False, index=True)  # TCP, UDP, ICMP, OTHER
    packet_size = db.Column(db.Integer, nullable=False, default=0)
    direction = db.Column(db.String(16), nullable=False, default="INBOUND")  # INBOUND, OUTBOUND, INTERNAL
    tcp_flags = db.Column(db.String(32), nullable=True)
    info_summary = db.Column(db.String(255), nullable=True)
    is_suspicious = db.Column(db.Boolean, nullable=False, default=False, index=True)
    source_type = db.Column(db.String(24), nullable=False, default="LIVE")

    monitoring_session = db.relationship("MonitoringSession", back_populates="packets")
    model_predictions = db.relationship("ModelPrediction", back_populates="packet", lazy="dynamic")

    __table_args__ = (
        db.Index("idx_packets_src_dst_time", "src_ip", "dst_ip", "timestamp"),
        db.Index("idx_packets_proto_time", "protocol", "timestamp"),
    )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "session_id": self.session_id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "packet_size": self.packet_size,
            "direction": self.direction,
            "tcp_flags": self.tcp_flags,
            "info_summary": self.info_summary,
            "is_suspicious": self.is_suspicious,
            "source_type": self.source_type,
        }


class NetworkSession(db.Model):
    """Aggregated 5-tuple network flow/connection metadata."""

    __tablename__ = "network_sessions"

    id = db.Column(db.Integer, primary_key=True)
    monitoring_session_id = db.Column(db.Integer, db.ForeignKey("monitoring_sessions.id"), nullable=True, index=True)
    src_ip = db.Column(db.String(64), nullable=False, index=True)
    dst_ip = db.Column(db.String(64), nullable=False, index=True)
    src_port = db.Column(db.Integer, nullable=True)
    dst_port = db.Column(db.Integer, nullable=True, index=True)
    protocol = db.Column(db.String(16), nullable=False, index=True)
    packet_count = db.Column(db.Integer, nullable=False, default=1)
    byte_count = db.Column(db.Integer, nullable=False, default=0)
    first_seen = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    last_seen = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, index=True)
    status = db.Column(db.String(24), nullable=False, default="ACTIVE")  # ACTIVE, CLOSED, FLAGGED

    monitoring_session = db.relationship("MonitoringSession", back_populates="network_sessions")

    __table_args__ = (
        db.Index("idx_flow_5tuple", "src_ip", "dst_ip", "src_port", "dst_port", "protocol"),
    )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "monitoring_session_id": self.monitoring_session_id,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "packet_count": self.packet_count,
            "byte_count": self.byte_count,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "status": self.status,
        }


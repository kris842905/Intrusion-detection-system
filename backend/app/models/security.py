"""Security alerts, detection rules, suspicious IPs, investigation notes, ML predictions, and settings."""

from __future__ import annotations

import json
from app.extensions import db
from app.models.user import utc_now

ALERT_SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational")
ALERT_STATUSES = ("Open", "Acknowledged", "Under Investigation", "Resolved", "False Positive")


class DetectionRule(db.Model):
    """Configurable signature and threshold intrusion detection rule."""

    __tablename__ = "detection_rules"

    id = db.Column(db.Integer, primary_key=True)
    rule_code = db.Column(db.String(40), unique=True, nullable=False, index=True)
    name = db.Column(db.String(140), nullable=False)
    category = db.Column(db.String(64), nullable=False, index=True)
    description = db.Column(db.Text, nullable=False)
    condition_json = db.Column(db.Text, nullable=False, default="{}")
    severity = db.Column(db.String(24), nullable=False, default="Medium", index=True)
    confidence_base = db.Column(db.Float, nullable=False, default=0.8)
    recommended_response = db.Column(db.Text, nullable=False, default="Inspect source traffic and correlate with logs.")
    enabled = db.Column(db.Boolean, nullable=False, default=True, index=True)
    is_builtin = db.Column(db.Boolean, nullable=False, default=False)
    created_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now)

    alerts = db.relationship("SecurityAlert", back_populates="rule", lazy="dynamic")

    def get_conditions(self) -> dict:
        try:
            return json.loads(self.condition_json or "{}")
        except json.JSONDecodeError:
            return {}

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "rule_code": self.rule_code,
            "name": self.name,
            "category": self.category,
            "description": self.description,
            "conditions": self.get_conditions(),
            "severity": self.severity,
            "confidence_base": self.confidence_base,
            "recommended_response": self.recommended_response,
            "enabled": self.enabled,
            "is_builtin": self.is_builtin,
            "created_by": self.created_by,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


class SecurityAlert(db.Model):
    """Persisted security alert with correlation, evidence, and investigation workflow."""

    __tablename__ = "security_alerts"

    id = db.Column(db.Integer, primary_key=True)
    alert_uid = db.Column(db.String(40), unique=True, nullable=False, index=True)
    title = db.Column(db.String(180), nullable=False)
    attack_category = db.Column(db.String(64), nullable=False, index=True)
    severity = db.Column(db.String(24), nullable=False, index=True)
    status = db.Column(db.String(32), nullable=False, default="Open", index=True)
    src_ip = db.Column(db.String(64), nullable=False, index=True)
    dst_ip = db.Column(db.String(64), nullable=False, index=True)
    src_port = db.Column(db.Integer, nullable=True)
    dst_port = db.Column(db.Integer, nullable=True, index=True)
    protocol = db.Column(db.String(16), nullable=False, default="TCP")
    detection_method = db.Column(db.String(40), nullable=False, default="Heuristic")
    rule_id = db.Column(db.Integer, db.ForeignKey("detection_rules.id"), nullable=True, index=True)
    rule_code = db.Column(db.String(40), nullable=True)
    rule_name = db.Column(db.String(140), nullable=True)
    confidence_score = db.Column(db.Float, nullable=False, default=0.75)
    evidence = db.Column(db.Text, nullable=False, default="{}")
    recommended_response = db.Column(db.Text, nullable=False, default="")
    correlation_key = db.Column(db.String(160), nullable=False, index=True)
    occurrence_count = db.Column(db.Integer, nullable=False, default=1)
    first_seen = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, index=True)
    last_seen = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, index=True)
    acknowledged_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    resolved_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    monitoring_session_id = db.Column(db.Integer, db.ForeignKey("monitoring_sessions.id"), nullable=True, index=True)

    rule = db.relationship("DetectionRule", back_populates="alerts")
    monitoring_session = db.relationship("MonitoringSession", back_populates="alerts")
    notes = db.relationship("InvestigationNote", back_populates="alert", lazy="dynamic", cascade="all, delete-orphan")

    def get_evidence(self) -> dict:
        try:
            return json.loads(self.evidence or "{}")
        except json.JSONDecodeError:
            return {"raw": self.evidence}

    def to_dict(self, include_notes: bool = False) -> dict:
        data = {
            "id": self.id,
            "alert_uid": self.alert_uid,
            "title": self.title,
            "attack_category": self.attack_category,
            "severity": self.severity,
            "status": self.status,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "detection_method": self.detection_method,
            "rule_id": self.rule_id,
            "rule_code": self.rule_code,
            "rule_name": self.rule_name,
            "confidence_score": round(float(self.confidence_score), 4),
            "evidence": self.get_evidence(),
            "recommended_response": self.recommended_response,
            "correlation_key": self.correlation_key,
            "occurrence_count": self.occurrence_count,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "acknowledged_by": self.acknowledged_by,
            "resolved_by": self.resolved_by,
            "monitoring_session_id": self.monitoring_session_id,
        }
        if include_notes:
            data["investigation_notes"] = [n.to_dict() for n in self.notes.order_by(InvestigationNote.created_at.desc()).all()]
        return data


class InvestigationNote(db.Model):
    """Analyst investigation notes linked to security alerts."""

    __tablename__ = "investigation_notes"

    id = db.Column(db.Integer, primary_key=True)
    alert_id = db.Column(db.Integer, db.ForeignKey("security_alerts.id"), nullable=False, index=True)
    author_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    note_text = db.Column(db.Text, nullable=False)
    status_change = db.Column(db.String(64), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)

    alert = db.relationship("SecurityAlert", back_populates="notes")
    author = db.relationship("User", back_populates="investigation_notes")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "alert_id": self.alert_id,
            "author_id": self.author_id,
            "author_username": self.author.username if self.author else "unknown",
            "note_text": self.note_text,
            "status_change": self.status_change,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class SuspiciousIP(db.Model):
    """Blocklist, allowlist, watchlist, and controlled prevention workflow state."""

    __tablename__ = "suspicious_ips"

    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(64), unique=True, nullable=False, index=True)
    list_type = db.Column(db.String(24), nullable=False, default="WATCHLIST", index=True)  # BLOCKLIST, ALLOWLIST, WATCHLIST
    threat_level = db.Column(db.String(24), nullable=False, default="Medium")
    reason = db.Column(db.Text, nullable=False, default="")
    source = db.Column(db.String(32), nullable=False, default="MANUAL")  # MANUAL, DETECTION, THREAT_INTEL
    hit_count = db.Column(db.Integer, nullable=False, default=1)
    prevention_status = db.Column(db.String(32), nullable=False, default="RECOMMENDED")
    proposed_command = db.Column(db.Text, nullable=True)
    rollback_command = db.Column(db.Text, nullable=True)
    approved_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    approved_at = db.Column(db.DateTime(timezone=True), nullable=True)
    first_seen = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    last_seen = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "ip_address": self.ip_address,
            "list_type": self.list_type,
            "threat_level": self.threat_level,
            "reason": self.reason,
            "source": self.source,
            "hit_count": self.hit_count,
            "prevention_status": self.prevention_status,
            "proposed_command": self.proposed_command,
            "rollback_command": self.rollback_command,
            "approved_by": self.approved_by,
            "approved_at": self.approved_at.isoformat() if self.approved_at else None,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
        }


class ModelPrediction(db.Model):
    """Stores ML model inferences explicitly separated from confirmed security incidents."""

    __tablename__ = "model_predictions"

    id = db.Column(db.Integer, primary_key=True)
    packet_id = db.Column(db.Integer, db.ForeignKey("network_packets.id"), nullable=True, index=True)
    monitoring_session_id = db.Column(db.Integer, db.ForeignKey("monitoring_sessions.id"), nullable=True, index=True)
    model_name = db.Column(db.String(48), nullable=False, index=True)
    prediction_label = db.Column(db.String(64), nullable=False, index=True)
    is_anomaly = db.Column(db.Boolean, nullable=False, default=False, index=True)
    anomaly_score = db.Column(db.Float, nullable=False, default=0.0)
    confidence = db.Column(db.Float, nullable=False, default=0.0)
    features_json = db.Column(db.Text, nullable=True)
    confirmed_incident = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, index=True)

    packet = db.relationship("NetworkPacket", back_populates="model_predictions")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "packet_id": self.packet_id,
            "monitoring_session_id": self.monitoring_session_id,
            "model_name": self.model_name,
            "prediction_label": self.prediction_label,
            "is_anomaly": self.is_anomaly,
            "anomaly_score": round(float(self.anomaly_score), 4),
            "confidence": round(float(self.confidence), 4),
            "confirmed_incident": self.confirmed_incident,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class SystemSetting(db.Model):
    """Dynamic runtime configuration stored in SQLite."""

    __tablename__ = "system_settings"

    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(80), unique=True, nullable=False, index=True)
    value = db.Column(db.Text, nullable=False)
    value_type = db.Column(db.String(16), nullable=False, default="str")  # int, float, bool, str, json
    category = db.Column(db.String(48), nullable=False, default="general")
    description = db.Column(db.Text, nullable=True)
    updated_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now)

    def parsed_value(self):
        if self.value_type == "int":
            return int(self.value)
        if self.value_type == "float":
            return float(self.value)
        if self.value_type == "bool":
            return str(self.value).strip().lower() in {"1", "true", "yes", "on"}
        if self.value_type == "json":
            return json.loads(self.value)
        return self.value

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "key": self.key,
            "value": self.parsed_value(),
            "raw_value": self.value,
            "value_type": self.value_type,
            "category": self.category,
            "description": self.description,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


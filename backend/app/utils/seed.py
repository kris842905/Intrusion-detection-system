"""Database initialization and safe idempotent seed data."""

from __future__ import annotations

import json
from flask import current_app

from app.extensions import db
from app.models import DetectionRule, SystemSetting, User

DEFAULT_RULES = [
    {
        "rule_code": "SIG-PORT-SCAN",
        "name": "Horizontal / Vertical Port Scan Probe",
        "category": "Port Scan",
        "description": "Detects a single source contacting an unusual number of distinct destination ports within a short time window.",
        "conditions": {"type": "port_scan", "min_unique_ports": 12, "window_seconds": 30},
        "severity": "High",
        "confidence_base": 0.88,
        "recommended_response": "Inspect source IP activity, verify if authorized vulnerability scanner, and add to watchlist/blocklist if unauthorized.",
    },
    {
        "rule_code": "SIG-SYN-SCAN",
        "name": "TCP SYN Half-Open Stealth Scan",
        "category": "Port Scan",
        "description": "Flags repeated TCP SYN packets without ACK across sensitive service ports.",
        "conditions": {"protocol": "TCP", "tcp_flags": "S", "dst_ports": [21, 22, 23, 25, 80, 443, 445, 3306, 3389, 8080], "threshold": 8, "window_seconds": 30},
        "severity": "High",
        "confidence_base": 0.86,
        "recommended_response": "Correlate SYN flood or stealth scan source with firewall logs and isolate scanning host.",
    },
    {
        "rule_code": "SIG-NULL-XMAS",
        "name": "Malformed TCP NULL / XMAS Scan Flags",
        "category": "Port Scan",
        "description": "Detects anomalous TCP flag combinations (FIN+PSH+URG or no flags) indicative of OS fingerprinting/stealth scanning.",
        "conditions": {"protocol": "TCP", "tcp_flags_any": ["FPU", "NONE", ""]},
        "severity": "Medium",
        "confidence_base": 0.91,
        "recommended_response": "Drop malformed TCP reconnaissance packets at perimeter and investigate source IP.",
    },
    {
        "rule_code": "SIG-BRUTE-AUTH",
        "name": "Repeated Authentication Failure Pattern",
        "category": "Brute Force",
        "description": "Detects repeated failed authentication events from auth logs or authorized test events targeting SSH, RDP, FTP, or web login.",
        "conditions": {"type": "brute_force", "auth_ports": [21, 22, 23, 3389, 5900], "threshold": 5, "window_seconds": 60},
        "severity": "High",
        "confidence_base": 0.92,
        "recommended_response": "Enforce account lockout / MFA, verify targeted account logs, and recommend temporary IP block.",
    },
    {
        "rule_code": "SIG-DOS-FLOOD",
        "name": "Single-Source High-Volume DoS Flood",
        "category": "DoS",
        "description": "Identifies abnormally high packet frequency from one source IP toward a single destination host.",
        "conditions": {"type": "dos", "packet_threshold": 150, "window_seconds": 10},
        "severity": "Critical",
        "confidence_base": 0.89,
        "recommended_response": "Apply rate-limiting on target service and evaluate source IP for emergency containment.",
    },
    {
        "rule_code": "SIG-DDOS-SPIKE",
        "name": "Multi-Source Distributed Denial of Service Indicator",
        "category": "DDoS",
        "description": "Detects coordinated traffic spikes from multiple distinct source IPs converging on a single destination.",
        "conditions": {"type": "ddos", "min_sources": 8, "packet_threshold": 200, "window_seconds": 10},
        "severity": "Critical",
        "confidence_base": 0.90,
        "recommended_response": "Enable upstream DDoS mitigation, rate-limit destination ingress, and capture forensic PCAP.",
    },
    {
        "rule_code": "SIG-ICMP-FLOOD",
        "name": "High-Rate ICMP Echo Sweep / Flood",
        "category": "DoS",
        "description": "Flags excessive ICMP packets that may indicate ping sweeps or ICMP flood exhaustion.",
        "conditions": {"protocol": "ICMP", "threshold": 40, "window_seconds": 10},
        "severity": "Medium",
        "confidence_base": 0.82,
        "recommended_response": "Throttle ICMP echo responses at gateway and review host reachability.",
    },
    {
        "rule_code": "SIG-JUMBO-PKT",
        "name": "Oversized / Anomalous Packet Payload Size",
        "category": "Anomaly",
        "description": "Detects abnormally large packet sizes (>1514 bytes) outside standard Ethernet MTU.",
        "conditions": {"min_packet_size": 1515},
        "severity": "Low",
        "confidence_base": 0.72,
        "recommended_response": "Verify whether jumbo frames are expected on this interface or investigate tunneling/fragmentation.",
    },
    {
        "rule_code": "SIG-INSECURE-PORT",
        "name": "Cleartext Legacy Protocol Traffic (Telnet / FTP)",
        "category": "Signature Match",
        "description": "Alerts on traffic targeting legacy unencrypted remote administration ports (21, 23, 513).",
        "conditions": {"protocol": "TCP", "dst_ports": [21, 23, 513]},
        "severity": "Medium",
        "confidence_base": 0.84,
        "recommended_response": "Migrate administrative sessions to SSH/SFTP and restrict legacy port exposure.",
    },
    {
        "rule_code": "SIG-C2-PORT",
        "name": "Suspicious High-Risk Administrative / Backdoor Port",
        "category": "Suspicious IP",
        "description": "Flags outbound or inbound connections to commonly abused C2/reverse-shell ports (4444, 5555, 6667, 31337).",
        "conditions": {"dst_ports": [4444, 5555, 6667, 1337, 31337]},
        "severity": "Critical",
        "confidence_base": 0.93,
        "recommended_response": "Isolate involved endpoint immediately, inspect running processes, and preserve volatile artifacts.",
    },
]

DEFAULT_SETTINGS = [
    ("alert_cooldown_seconds", "60", "int", "detection", "Cooldown window in seconds to suppress duplicate correlated alerts."),
    ("port_scan_threshold_ports", "12", "int", "detection", "Unique destination ports contacted before raising a Port Scan alert."),
    ("port_scan_window_seconds", "30", "int", "detection", "Sliding time window in seconds for Port Scan correlation."),
    ("dos_packet_threshold", "150", "int", "detection", "Packets from one source to one target within window for DoS alert."),
    ("dos_window_seconds", "10", "int", "detection", "Sliding window in seconds for single-source DoS detection."),
    ("ddos_source_threshold", "8", "int", "detection", "Distinct source IPs targeting one destination for DDoS detection."),
    ("ddos_packet_threshold", "200", "int", "detection", "Total packets toward target within window for DDoS detection."),
    ("ddos_window_seconds", "10", "int", "detection", "Sliding window in seconds for DDoS correlation."),
    ("brute_force_threshold", "5", "int", "detection", "Failed auth events within window before raising Brute Force alert."),
    ("brute_force_window_seconds", "60", "int", "detection", "Sliding window in seconds for Brute Force detection."),
    ("capture_default_packet_limit", "5000", "int", "capture", "Safety cap on packets captured per monitoring session."),
    ("prevention_mode", "detection_only", "str", "prevention", "Operating mode: detection_only or supervised_approval."),
    ("geoip_enabled", "false", "bool", "integrations", "Enable optional external GeoIP enrichment lookups."),
    ("ml_anomaly_threshold", "0.65", "float", "ml", "Confidence/anomaly score threshold for flagging ML predictions."),
]


def seed_database() -> None:
    """Create initial admin account, built-in rules, and system settings if absent."""
    # Seed admin user if no users exist
    if User.query.count() == 0:
        admin = User(
            username=current_app.config["DEFAULT_ADMIN_USERNAME"],
            email=current_app.config["DEFAULT_ADMIN_EMAIL"],
            role="ADMIN",
            full_name="System Administrator",
            is_active=True,
        )
        admin.set_password(current_app.config["DEFAULT_ADMIN_PASSWORD"])
        db.session.add(admin)

        analyst = User(
            username="analyst",
            email="analyst@nids.local",
            role="SECURITY_ANALYST",
            full_name="SOC Security Analyst",
            is_active=True,
        )
        analyst.set_password("Analyst@NIDS2026!")
        db.session.add(analyst)

        viewer = User(
            username="viewer",
            email="viewer@nids.local",
            role="VIEWER",
            full_name="Read-Only Auditor",
            is_active=True,
        )
        viewer.set_password("Viewer@NIDS2026!")
        db.session.add(viewer)
        db.session.flush()

    # Seed detection rules idempotently
    existing_codes = {r.rule_code for r in DetectionRule.query.all()}
    for rule_def in DEFAULT_RULES:
        if rule_def["rule_code"] not in existing_codes:
            rule = DetectionRule(
                rule_code=rule_def["rule_code"],
                name=rule_def["name"],
                category=rule_def["category"],
                description=rule_def["description"],
                condition_json=json.dumps(rule_def["conditions"]),
                severity=rule_def["severity"],
                confidence_base=rule_def["confidence_base"],
                recommended_response=rule_def["recommended_response"],
                enabled=True,
                is_builtin=True,
            )
            db.session.add(rule)

    # Seed settings idempotently
    existing_keys = {s.key for s in SystemSetting.query.all()}
    for key, val, vtype, cat, desc in DEFAULT_SETTINGS:
        if key not in existing_keys:
            db.session.add(
                SystemSetting(
                    key=key,
                    value=val,
                    value_type=vtype,
                    category=cat,
                    description=desc,
                )
            )

    db.session.commit()


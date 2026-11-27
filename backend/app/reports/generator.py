"""PDF and CSV Security Monitoring Report Generator."""

from __future__ import annotations

import csv
import io
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.models import (
    DetectionRule,
    ModelPrediction,
    MonitoringSession,
    NetworkPacket,
    SecurityAlert,
    SuspiciousIP,
)


def _parse_iso_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def build_report_data(date_from: str | None = None, date_to: str | None = None, ml_metrics: dict[str, Any] | None = None) -> dict[str, Any]:
    """Aggregate real database telemetry for reporting (JSON, CSV, PDF)."""
    dt_from = _parse_iso_dt(date_from)
    dt_to = _parse_iso_dt(date_to)

    pkt_q = NetworkPacket.query
    alert_q = SecurityAlert.query
    if dt_from:
        pkt_q = pkt_q.filter(NetworkPacket.timestamp >= dt_from)
        alert_q = alert_q.filter(SecurityAlert.last_seen >= dt_from)
    if dt_to:
        pkt_q = pkt_q.filter(NetworkPacket.timestamp <= dt_to)
        alert_q = alert_q.filter(SecurityAlert.last_seen <= dt_to)

    total_packets = pkt_q.count()
    alerts = alert_q.order_by(SecurityAlert.last_seen.desc()).all()
    total_alerts = len(alerts)

    severity_counts = Counter(a.severity for a in alerts)
    category_counts = Counter(a.attack_category for a in alerts)
    status_counts = Counter(a.status for a in alerts)
    ip_counts = Counter(a.src_ip for a in alerts)

    timeline_counts: Counter[str] = Counter()
    for a in alerts:
        if a.last_seen:
            timeline_counts[a.last_seen.strftime("%Y-%m-%d %H:00")] += 1

    resolved_count = sum(1 for a in alerts if a.status in ("Resolved", "False Positive"))
    unresolved_count = total_alerts - resolved_count

    active_rules = DetectionRule.query.filter_by(enabled=True).count()
    total_rules = DetectionRule.query.count()
    sessions_count = MonitoringSession.query.count()
    ml_pred_count = ModelPrediction.query.count()
    ml_anomaly_count = ModelPrediction.query.filter_by(is_anomaly=True).count()
    blocklisted_count = SuspiciousIP.query.filter_by(list_type="BLOCKLIST").count()

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "date_from": date_from,
        "date_to": date_to,
        "summary": {
            "total_packets_analyzed": total_packets,
            "total_threats_detected": total_alerts,
            "resolved_alerts": resolved_count,
            "unresolved_alerts": unresolved_count,
            "monitoring_sessions": sessions_count,
            "active_detection_rules": active_rules,
            "total_detection_rules": total_rules,
            "ml_predictions_total": ml_pred_count,
            "ml_anomalies_flagged": ml_anomaly_count,
            "blocklisted_ips": blocklisted_count,
        },
        "severity_breakdown": dict(severity_counts),
        "category_breakdown": dict(category_counts),
        "status_breakdown": dict(status_counts),
        "top_suspicious_ips": [{"ip": ip, "alerts": cnt} for ip, cnt in ip_counts.most_common(10)],
        "detection_timeline": [{"bucket": k, "count": v} for k, v in sorted(timeline_counts.items())],
        "engine_performance": {
            "active_rules": active_rules,
            "ml_accuracy": (ml_metrics or {}).get("models", {}).get("random_forest", {}).get("accuracy"),
            "ml_f1_score": (ml_metrics or {}).get("models", {}).get("random_forest", {}).get("f1_score"),
        },
        "alerts": [a.to_dict() for a in alerts[:200]],
    }


def export_report_csv(report: dict[str, Any]) -> bytes:
    """Render report summary + alert table as CSV bytes."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["SentinelNIDS Security Report", report["generated_at"]])
    writer.writerow(["Total Packets Analyzed", report["summary"]["total_packets_analyzed"]])
    writer.writerow(["Total Threats Detected", report["summary"]["total_threats_detected"]])
    writer.writerow(["Resolved Alerts", report["summary"]["resolved_alerts"]])
    writer.writerow(["Unresolved Alerts", report["summary"]["unresolved_alerts"]])
    writer.writerow([])
    writer.writerow([
        "Alert UID",
        "Timestamp",
        "Severity",
        "Status",
        "Category",
        "Source IP",
        "Destination IP",
        "Dst Port",
        "Protocol",
        "Method",
        "Rule Code",
        "Confidence",
        "Occurrences",
        "Title",
    ])
    for a in report["alerts"]:
        writer.writerow([
            a["alert_uid"],
            a["last_seen"],
            a["severity"],
            a["status"],
            a["attack_category"],
            a["src_ip"],
            a["dst_ip"],
            a["dst_port"] or "",
            a["protocol"],
            a["detection_method"],
            a["rule_code"] or "",
            a["confidence_score"],
            a["occurrence_count"],
            a["title"],
        ])
    return buf.getvalue().encode("utf-8")


def export_report_pdf(report: dict[str, Any]) -> bytes:
    """Render structured SOC PDF report using ReportLab."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
    styles = getSampleStyleSheet()
    elements = []

    elements.append(Paragraph("SentinelNIDS — Network Intrusion Detection Security Report", styles["Title"]))
    elements.append(Paragraph(f"Generated (UTC): {report['generated_at']}", styles["Normal"]))
    if report["date_from"] or report["date_to"]:
        elements.append(Paragraph(f"Window: {report['date_from'] or 'Start'} to {report['date_to'] or 'Present'}", styles["Normal"]))
    elements.append(Spacer(1, 14))

    s = report["summary"]
    elements.append(Paragraph("Executive Monitoring Summary", styles["Heading2"]))
    summary_table = Table(
        [
            ["Metric", "Value", "Metric", "Value"],
            ["Packets Analyzed", str(s["total_packets_analyzed"]), "Threats Detected", str(s["total_threats_detected"])],
            ["Resolved Alerts", str(s["resolved_alerts"]), "Unresolved Alerts", str(s["unresolved_alerts"])],
            ["Active Rules", f"{s['active_detection_rules']}/{s['total_detection_rules']}", "Monitoring Sessions", str(s["monitoring_sessions"])],
            ["ML Predictions", str(s["ml_predictions_total"]), "ML Anomalies", str(s["ml_anomalies_flagged"])],
        ],
        colWidths=[130, 120, 130, 120],
    )
    summary_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("PADDING", (0, 0), (-1, -1), 6),
        ])
    )
    elements.append(summary_table)
    elements.append(Spacer(1, 14))

    elements.append(Paragraph("Severity & Category Distribution", styles["Heading2"]))
    sev_rows = [["Severity", "Count"]] + [[k, str(v)] for k, v in report["severity_breakdown"].items()]
    if len(sev_rows) == 1:
        sev_rows.append(["None", "0"])
    sev_table = Table(sev_rows, colWidths=[180, 100])
    sev_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("PADDING", (0, 0), (-1, -1), 5),
        ])
    )
    elements.append(sev_table)
    elements.append(Spacer(1, 14))

    elements.append(Paragraph("Top Suspicious Source IPs", styles["Heading2"]))
    ip_rows = [["Source IP", "Alert Count"]] + [[item["ip"], str(item["alerts"])] for item in report["top_suspicious_ips"]]
    if len(ip_rows) == 1:
        ip_rows.append(["No suspicious IPs recorded", "0"])
    ip_table = Table(ip_rows, colWidths=[220, 100])
    ip_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("PADDING", (0, 0), (-1, -1), 5),
        ])
    )
    elements.append(ip_table)
    elements.append(Spacer(1, 14))

    elements.append(Paragraph("Recent Security Alerts (Top 25)", styles["Heading2"]))
    alert_rows = [["UID", "Severity", "Category", "Source -> Dest", "Status"]]
    for a in report["alerts"][:25]:
        alert_rows.append([
            a["alert_uid"],
            a["severity"],
            a["attack_category"],
            f"{a['src_ip']} -> {a['dst_ip']}",
            a["status"],
        ])
    if len(alert_rows) == 1:
        alert_rows.append(["-", "-", "No alerts in period", "-", "-"])
    alert_table = Table(alert_rows, colWidths=[85, 65, 95, 185, 95])
    alert_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("PADDING", (0, 0), (-1, -1), 4),
        ])
    )
    elements.append(alert_table)

    doc.build(elements)
    return buf.getvalue()


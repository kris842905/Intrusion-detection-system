"""Reporting routes supporting JSON summary, CSV export, and PDF export."""

from __future__ import annotations

from flask import Blueprint, Response, current_app, jsonify, request
from flask_jwt_extended import jwt_required

from app.extensions import db
from app.reports.generator import build_report_data, export_report_csv, export_report_pdf
from app.utils.security import record_audit_log

reports_bp = Blueprint("reports", __name__, url_prefix="/api/reports")


@reports_bp.get("/summary")
@jwt_required()
def get_report_summary():
    date_from = request.args.get("date_from")
    date_to = request.args.get("date_to")
    ml_mgr = current_app.extensions.get("ml_manager")
    report = build_report_data(date_from=date_from, date_to=date_to, ml_metrics=ml_mgr.metrics if ml_mgr else None)
    return jsonify(report), 200


@reports_bp.get("/export/csv")
@jwt_required()
def download_csv():
    date_from = request.args.get("date_from")
    date_to = request.args.get("date_to")
    ml_mgr = current_app.extensions.get("ml_manager")
    report = build_report_data(date_from=date_from, date_to=date_to, ml_metrics=ml_mgr.metrics if ml_mgr else None)
    csv_bytes = export_report_csv(report)
    record_audit_log(action="REPORT_EXPORTED_CSV", resource_type="report", details="Exported security CSV report")
    db.session.commit()
    return Response(
        csv_bytes,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=sentinel_nids_report.csv"},
    )


@reports_bp.get("/export/pdf")
@jwt_required()
def download_pdf():
    date_from = request.args.get("date_from")
    date_to = request.args.get("date_to")
    ml_mgr = current_app.extensions.get("ml_manager")
    report = build_report_data(date_from=date_from, date_to=date_to, ml_metrics=ml_mgr.metrics if ml_mgr else None)
    pdf_bytes = export_report_pdf(report)
    record_audit_log(action="REPORT_EXPORTED_PDF", resource_type="report", details="Exported security PDF report")
    db.session.commit()
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": "attachment; filename=sentinel_nids_report.pdf"},
    )


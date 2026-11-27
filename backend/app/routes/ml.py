"""Machine Learning training, evaluation metrics, and prediction API routes."""

from __future__ import annotations

import os
from pathlib import Path
from flask import Blueprint, current_app, jsonify, request
from flask_jwt_extended import jwt_required
from werkzeug.utils import secure_filename

from app.extensions import db
from app.models import ModelPrediction
from app.utils.security import parse_pagination, record_audit_log, roles_required

ml_bp = Blueprint("ml", __name__, url_prefix="/api/ml")


@ml_bp.get("/status")
@jwt_required()
def ml_status():
    manager = current_app.extensions["ml_manager"]
    datasets_dir = Path(current_app.config["DATASETS_FOLDER"])
    available_csvs = sorted([p.name for p in datasets_dir.glob("*.csv")]) if datasets_dir.exists() else []
    total_preds = ModelPrediction.query.count()
    anomalies_preds = ModelPrediction.query.filter_by(is_anomaly=True).count()
    confirmed_preds = ModelPrediction.query.filter_by(confirmed_incident=True).count()

    return jsonify({
        "ready": manager.is_ready(),
        "metrics": manager.metrics,
        "available_datasets": available_csvs,
        "prediction_stats": {
            "total_predictions": total_preds,
            "model_flagged_anomalies": anomalies_preds,
            "corroborated_by_rule_alerts": confirmed_preds,
            "note": "ML predictions are statistical risk indicators and are tracked separately from confirmed security alerts.",
        },
    }), 200


@ml_bp.post("/train")
@roles_required("ADMIN", "SECURITY_ANALYST")
def train_models():
    manager = current_app.extensions["ml_manager"]
    datasets_dir = Path(current_app.config["DATASETS_FOLDER"])
    datasets_dir.mkdir(parents=True, exist_ok=True)

    dataset_path = None
    if "file" in request.files and request.files["file"].filename:
        f = request.files["file"]
        safe = secure_filename(f.filename)
        if not safe.lower().endswith(".csv"):
            return jsonify({"error": "Only CSV datasets are supported"}), 400
        dest = datasets_dir / safe
        f.save(dest)
        dataset_path = str(dest)
    else:
        data = request.get_json(silent=True) or {}
        ds_name = (data.get("dataset_filename") or "").strip()
        if ds_name:
            candidate = (datasets_dir / secure_filename(ds_name)).resolve()
            if not candidate.exists():
                return jsonify({"error": f"Dataset '{ds_name}' not found in datasets/"}), 404
            dataset_path = str(candidate)

    try:
        metrics = manager.train(dataset_path=dataset_path)
    except Exception as exc:
        return jsonify({"error": f"Model training failed: {exc}"}), 400

    record_audit_log(
        action="ML_MODELS_TRAINED",
        resource_type="ml_pipeline",
        details=f"Trained RF, DT, IsolationForest on {metrics.get('dataset_source')} ({metrics.get('sample_count')} samples)",
    )
    db.session.commit()
    return jsonify({"message": "Models trained and evaluated successfully", "metrics": metrics}), 200


@ml_bp.post("/predict")
@jwt_required()
def predict_traffic():
    manager = current_app.extensions["ml_manager"]
    data = request.get_json(silent=True) or {}
    model_name = str(data.get("model_name", "random_forest")).strip()
    rate_hint = float(data.get("rate_hint", 1.0))

    packet_meta = {
        "protocol": str(data.get("protocol", "TCP")).upper(),
        "packet_size": int(data.get("packet_size", 64)),
        "src_port": data.get("src_port", 51000),
        "dst_port": data.get("dst_port", 80),
        "tcp_flags": str(data.get("tcp_flags", "A")),
        "direction": str(data.get("direction", "INBOUND")).upper(),
    }

    result = manager.predict(packet_meta, model_name=model_name, rate_hint=rate_hint)
    pred_row = ModelPrediction(
        model_name=result["model_name"],
        prediction_label=result["prediction_label"],
        is_anomaly=result["is_anomaly"],
        anomaly_score=result["anomaly_score"],
        confidence=result["confidence"],
        confirmed_incident=False,
    )
    db.session.add(pred_row)
    db.session.commit()
    return jsonify({
        "prediction": result,
        "prediction_id": pred_row.id,
        "confirmed_incident": False,
        "disclaimer": "ML prediction is advisory only and distinct from a confirmed security incident.",
    }), 200


@ml_bp.get("/predictions")
@jwt_required()
def list_predictions():
    page, per_page = parse_pagination(default_per_page=30)
    anomalies_only = request.args.get("anomalies_only") == "true"
    q = ModelPrediction.query
    if anomalies_only:
        q = q.filter(ModelPrediction.is_anomaly.is_(True))
    pagination = q.order_by(ModelPrediction.created_at.desc(), ModelPrediction.id.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    return jsonify({
        "predictions": [p.to_dict() for p in pagination.items],
        "total": pagination.total,
        "page": pagination.page,
        "pages": pagination.pages,
    }), 200


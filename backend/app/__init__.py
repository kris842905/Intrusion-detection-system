"""Flask application factory for SentinelNIDS."""

from __future__ import annotations

import logging
import os
from pathlib import Path

from flask import Flask, jsonify

from config.settings import Config
from app.extensions import cors, db, jwt, socketio
from app.ml.pipeline import MLModelManager
from app.packet_capture.manager import capture_manager
from app.routes.alerts import alerts_bp
from app.routes.auth import auth_bp, users_bp
from app.routes.dashboard import dashboard_bp
from app.routes.logs import logs_bp
from app.routes.ml import ml_bp
from app.routes.monitoring import monitoring_bp
from app.routes.prevention import prevention_bp
from app.routes.reports import reports_bp
from app.routes.rules import rules_bp
from app.routes.settings import settings_bp
from app.utils.seed import seed_database


def _configure_logging(app: Flask) -> None:
    log_dir = Path(app.config["LOG_FOLDER"])
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "nids_backend.log"
    if not app.logger.handlers:
        handler = logging.FileHandler(log_file, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
        app.logger.addHandler(handler)
        app.logger.setLevel(logging.INFO)


def create_app(config_class: type = Config, train_ml_if_missing: bool = True) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config_class)

    os.makedirs(app.config["INSTANCE_DIR"], exist_ok=True)
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    os.makedirs(app.config["DATASETS_FOLDER"], exist_ok=True)
    os.makedirs(app.config["MODELS_STORE_FOLDER"], exist_ok=True)
    _configure_logging(app)

    db.init_app(app)
    jwt.init_app(app)
    cors.init_app(app, resources={r"/api/*": {"origins": app.config["CORS_ORIGINS"]}}, supports_credentials=True)
    socketio.init_app(app, cors_allowed_origins=app.config["CORS_ORIGINS"])

    # Register blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(users_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(monitoring_bp)
    app.register_blueprint(alerts_bp)
    app.register_blueprint(rules_bp)
    app.register_blueprint(ml_bp)
    app.register_blueprint(logs_bp)
    app.register_blueprint(prevention_bp)
    app.register_blueprint(reports_bp)
    app.register_blueprint(settings_bp)

    @app.get("/api/health")
    def health():
        return jsonify({"status": "ok", "service": "SentinelNIDS Backend"}), 200

    @jwt.unauthorized_loader
    def _missing_token(reason: str):
        return jsonify({"error": f"Authentication required: {reason}"}), 401

    @jwt.invalid_token_loader
    def _invalid_token(reason: str):
        return jsonify({"error": f"Invalid authentication token: {reason}"}), 401

    @jwt.expired_token_loader
    def _expired_token(_jwt_header, _jwt_payload):
        return jsonify({"error": "Authentication token expired"}), 401

    ml_manager = MLModelManager(app.config["MODELS_STORE_FOLDER"])
    if train_ml_if_missing and not ml_manager.is_ready():
        ml_manager.train()
    app.extensions["ml_manager"] = ml_manager
    capture_manager.init_app(app, ml_manager)

    with app.app_context():
        db.create_all()
        seed_database()

    return app


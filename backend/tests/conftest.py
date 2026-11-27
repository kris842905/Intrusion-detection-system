"""Pytest configuration and shared fixtures for SentinelNIDS backend tests."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app
from app.detection.engine import detection_engine
from app.extensions import db
from app.packet_capture.manager import capture_manager
from config.settings import TestingConfig


@pytest.fixture()
def app(tmp_path):
    class IsolatedTestConfig(TestingConfig):
        INSTANCE_DIR = tmp_path / "instance"
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{(tmp_path / 'test_nids.db').as_posix()}"
        UPLOAD_FOLDER = str(tmp_path / "uploads")
        LOG_FOLDER = str(tmp_path / "logs")
        DATASETS_FOLDER = str(tmp_path / "datasets")
        MODELS_STORE_FOLDER = str(tmp_path / "models_store")

    detection_engine.reset_state()
    flask_app = create_app(IsolatedTestConfig, train_ml_if_missing=False)
    yield flask_app
    with flask_app.app_context():
        capture_manager.stop_active_session()
        db.session.remove()
        db.drop_all()
        db.engine.dispose()


@pytest.fixture()
def client(app):
    return app.test_client()


def login_and_get_headers(client, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.get_json()
    token = resp.get_json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def admin_headers(client):
    return login_and_get_headers(client, "admin", "Admin@NIDS2026!")


@pytest.fixture()
def analyst_headers(client):
    return login_and_get_headers(client, "analyst", "Analyst@NIDS2026!")


@pytest.fixture()
def viewer_headers(client):
    return login_and_get_headers(client, "viewer", "Viewer@NIDS2026!")


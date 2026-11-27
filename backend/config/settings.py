"""Application configuration loader with environment validation and secure defaults."""

from __future__ import annotations

import os
import secrets
from datetime import timedelta
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BASE_DIR.parent

load_dotenv(PROJECT_ROOT / ".env")


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(value: str | None, default: int) -> int:
    try:
        return int(value) if value is not None else default
    except ValueError:
        return default


def _get_or_generate_runtime_secret(env_var: str) -> str:
    """Return configured secret or generate an ephemeral per-process secret for dev."""
    val = os.getenv(env_var)
    if val and not val.startswith("change-this"):
        return val
    return secrets.token_hex(32)


class Config:
    """Base Flask configuration."""

    IS_VERCEL = os.getenv("VERCEL") == "1"
    PROJECT_ROOT = PROJECT_ROOT
    BACKEND_DIR = BASE_DIR
    _writable_root = Path("/tmp/sentinel_nids") if IS_VERCEL else BASE_DIR
    INSTANCE_DIR = _writable_root / "instance"
    UPLOAD_FOLDER = "/tmp/sentinel_nids/uploads" if IS_VERCEL else str((BASE_DIR / os.getenv("UPLOAD_FOLDER", "../uploads")).resolve())
    LOG_FOLDER = "/tmp/sentinel_nids/logs" if IS_VERCEL else str((PROJECT_ROOT / "logs").resolve())
    DATASETS_FOLDER = "/tmp/sentinel_nids/datasets" if IS_VERCEL else str((PROJECT_ROOT / "datasets").resolve())
    MODELS_STORE_FOLDER = "/tmp/sentinel_nids/models_store" if IS_VERCEL else str((BASE_DIR / "models_store").resolve())

    SECRET_KEY = _get_or_generate_runtime_secret("SECRET_KEY")
    JWT_SECRET_KEY = _get_or_generate_runtime_secret("JWT_SECRET_KEY")
    JWT_ACCESS_TOKEN_EXPIRES = timedelta(
        minutes=_parse_int(os.getenv("JWT_ACCESS_TOKEN_EXPIRES_MINUTES"), 480)
    )
    JWT_TOKEN_LOCATION = ["headers"]

    _db_url = os.getenv("DATABASE_URL") or os.getenv("POSTGRES_URL") or f"sqlite:///{(INSTANCE_DIR / 'nids.db').as_posix()}"
    if _db_url.startswith("postgres://"):
        _db_url = _db_url.replace("postgres://", "postgresql://", 1)
    if _db_url.startswith("sqlite:///") and not _db_url.startswith("sqlite:////"):
        # Relative sqlite path: anchor inside instance directory
        rel_name = _db_url.replace("sqlite:///", "", 1)
        if "/" not in rel_name and "\\" not in rel_name:
            _db_url = f"sqlite:///{(INSTANCE_DIR / rel_name).as_posix()}"
    SQLALCHEMY_DATABASE_URI = _db_url
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {"connect_args": {"check_same_thread": False}} if _db_url.startswith("sqlite") else {}

    CORS_ORIGINS = [
        origin.strip()
        for origin in os.getenv(
            "CORS_ORIGINS",
            "http://localhost:5173,http://127.0.0.1:5173,https://sentinel-nids-seven.vercel.app,https://sentinel-nids-pro-team07.vercel.app",
        ).split(",")
        if origin.strip()
    ]

    MAX_CONTENT_LENGTH = _parse_int(os.getenv("MAX_CONTENT_LENGTH_MB"), 50) * 1024 * 1024
    CAPTURE_DEFAULT_PACKET_LIMIT = _parse_int(os.getenv("CAPTURE_DEFAULT_PACKET_LIMIT"), 5000)
    CAPTURE_PROMISCUOUS_MODE = _parse_bool(os.getenv("CAPTURE_PROMISCUOUS_MODE"), False)

    # Detection Engine Defaults
    ALERT_COOLDOWN_SECONDS = _parse_int(os.getenv("ALERT_COOLDOWN_SECONDS"), 60)
    PORT_SCAN_THRESHOLD_PORTS = _parse_int(os.getenv("PORT_SCAN_THRESHOLD_PORTS"), 12)
    PORT_SCAN_WINDOW_SECONDS = _parse_int(os.getenv("PORT_SCAN_WINDOW_SECONDS"), 30)
    DOS_PACKET_THRESHOLD = _parse_int(os.getenv("DOS_PACKET_THRESHOLD"), 150)
    DOS_WINDOW_SECONDS = _parse_int(os.getenv("DOS_WINDOW_SECONDS"), 10)
    DDOS_SOURCE_THRESHOLD = _parse_int(os.getenv("DDOS_SOURCE_THRESHOLD"), 8)
    DDOS_PACKET_THRESHOLD = _parse_int(os.getenv("DDOS_PACKET_THRESHOLD"), 200)
    DDOS_WINDOW_SECONDS = _parse_int(os.getenv("DDOS_WINDOW_SECONDS"), 10)
    BRUTE_FORCE_THRESHOLD = _parse_int(os.getenv("BRUTE_FORCE_THRESHOLD"), 5)
    BRUTE_FORCE_WINDOW_SECONDS = _parse_int(os.getenv("BRUTE_FORCE_WINDOW_SECONDS"), 60)

    # Optional external integrations
    GEOIP_ENABLED = _parse_bool(os.getenv("GEOIP_ENABLED"), False)
    GEOIP_PROVIDER_URL = os.getenv("GEOIP_PROVIDER_URL", "https://ipapi.co/{ip}/json/")
    ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")

    # Prevention
    PREVENTION_AUTO_FIREWALL = _parse_bool(os.getenv("PREVENTION_AUTO_FIREWALL"), False)

    # Default admin seed
    DEFAULT_ADMIN_USERNAME = os.getenv("DEFAULT_ADMIN_USERNAME", "admin")
    DEFAULT_ADMIN_EMAIL = os.getenv("DEFAULT_ADMIN_EMAIL", "admin@nids.local")
    DEFAULT_ADMIN_PASSWORD = os.getenv("DEFAULT_ADMIN_PASSWORD", "Admin@NIDS2026!")


class TestingConfig(Config):
    """Configuration for automated Pytest suite."""

    TESTING = True
    SECRET_KEY = "test-secret-key-for-automated-pytest-suite-only"
    JWT_SECRET_KEY = "test-jwt-secret-key-for-automated-pytest-suite-only"
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    SQLALCHEMY_ENGINE_OPTIONS = {"connect_args": {"check_same_thread": False}}


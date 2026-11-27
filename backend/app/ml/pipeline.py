"""Scikit-learn Intrusion Detection & Anomaly ML Pipeline (RF, DT, Isolation Forest)."""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

FEATURE_NAMES = [
    "packet_size",
    "protocol_code",
    "src_port",
    "dst_port",
    "is_well_known_port",
    "is_high_risk_port",
    "flag_syn",
    "flag_ack",
    "flag_rst",
    "flag_fin_psh_urg",
    "direction_code",
    "rate_hint",
]

HIGH_RISK_PORTS = {21, 23, 445, 1337, 3389, 4444, 5555, 6667, 31337}
PROTOCOL_MAP = {"OTHER": 0, "TCP": 1, "UDP": 2, "ICMP": 3}
DIRECTION_MAP = {"INTERNAL": 0, "INBOUND": 1, "OUTBOUND": 2}


def extract_features_from_packet(pkt: dict[str, Any], rate_hint: float = 1.0) -> list[float]:
    """Convert normalized packet metadata into the 12-feature numeric vector."""
    proto = str(pkt.get("protocol", "OTHER")).upper()
    src_port = int(pkt.get("src_port") or 0)
    dst_port = int(pkt.get("dst_port") or 0)
    pkt_size = float(pkt.get("packet_size") or 0)
    flags = str(pkt.get("tcp_flags") or "")
    direction = str(pkt.get("direction", "INTERNAL")).upper()

    return [
        pkt_size,
        float(PROTOCOL_MAP.get(proto, 0)),
        float(src_port),
        float(dst_port),
        1.0 if 0 < dst_port < 1024 else 0.0,
        1.0 if dst_port in HIGH_RISK_PORTS else 0.0,
        1.0 if "S" in flags else 0.0,
        1.0 if "A" in flags else 0.0,
        1.0 if "R" in flags else 0.0,
        1.0 if any(ch in flags for ch in ("F", "P", "U")) else 0.0,
        float(DIRECTION_MAP.get(direction, 0)),
        float(rate_hint),
    ]


def generate_synthetic_benchmark_dataset(n_samples: int = 2400, seed: int = 42) -> pd.DataFrame:
    """
    Generate a reproducible synthetic benchmark training dataset modeling
    normal traffic + PortScan, DoS, DDoS, BruteForce, and C2_Suspicious patterns.
    Used when external datasets (CIC-IDS2017 / UNSW-NB15 / NSL-KDD) are not yet downloaded.
    """
    rng = np.random.default_rng(seed)
    rows: list[dict[str, Any]] = []

    counts = {
        "Normal": int(n_samples * 0.50),
        "PortScan": int(n_samples * 0.14),
        "DoS": int(n_samples * 0.12),
        "DDoS": int(n_samples * 0.10),
        "BruteForce": int(n_samples * 0.08),
        "C2_Suspicious": n_samples - int(n_samples * 0.94),
    }

    for _ in range(counts["Normal"]):
        proto = rng.choice([1, 2, 3], p=[0.70, 0.25, 0.05])
        dst_p = int(rng.choice([80, 443, 8443])) if proto == 1 else (int(rng.choice([53, 123])) if proto == 2 else 0)
        rows.append({
            "packet_size": float(rng.integers(60, 1450)),
            "protocol_code": float(proto),
            "src_port": float(rng.integers(32768, 61000)) if proto != 3 else 0.0,
            "dst_port": float(dst_p),
            "is_well_known_port": 1.0 if 0 < dst_p < 1024 else 0.0,
            "is_high_risk_port": 0.0,
            "flag_syn": 0.0,
            "flag_ack": 1.0 if proto == 1 else 0.0,
            "flag_rst": 0.0,
            "flag_fin_psh_urg": 1.0 if (proto == 1 and rng.random() < 0.4) else 0.0,
            "direction_code": float(rng.choice([1, 2])),
            "rate_hint": float(rng.uniform(1.0, 8.0)),
            "label": "Normal",
        })

    for _ in range(counts["PortScan"]):
        dst_p = int(rng.integers(1, 10240))
        rows.append({
            "packet_size": float(rng.integers(40, 74)),
            "protocol_code": 1.0,
            "src_port": float(rng.integers(35000, 65000)),
            "dst_port": float(dst_p),
            "is_well_known_port": 1.0 if 0 < dst_p < 1024 else 0.0,
            "is_high_risk_port": 1.0 if dst_p in HIGH_RISK_PORTS else 0.0,
            "flag_syn": 1.0,
            "flag_ack": 0.0,
            "flag_rst": 0.0,
            "flag_fin_psh_urg": 0.0,
            "direction_code": 1.0,
            "rate_hint": float(rng.uniform(12.0, 45.0)),
            "label": "PortScan",
        })

    for _ in range(counts["DoS"]):
        rows.append({
            "packet_size": float(rng.integers(1200, 1514)),
            "protocol_code": 1.0,
            "src_port": float(rng.integers(1024, 65000)),
            "dst_port": float(rng.choice([80, 443])),
            "is_well_known_port": 1.0,
            "is_high_risk_port": 0.0,
            "flag_syn": 1.0,
            "flag_ack": 0.0,
            "flag_rst": 0.0,
            "flag_fin_psh_urg": 0.0,
            "direction_code": 1.0,
            "rate_hint": float(rng.uniform(80.0, 260.0)),
            "label": "DoS",
        })

    for _ in range(counts["DDoS"]):
        rows.append({
            "packet_size": float(rng.integers(900, 1500)),
            "protocol_code": 2.0,
            "src_port": float(rng.integers(1024, 65000)),
            "dst_port": float(rng.choice([53, 80, 443])),
            "is_well_known_port": 1.0,
            "is_high_risk_port": 0.0,
            "flag_syn": 0.0,
            "flag_ack": 0.0,
            "flag_rst": 0.0,
            "flag_fin_psh_urg": 0.0,
            "direction_code": 1.0,
            "rate_hint": float(rng.uniform(120.0, 400.0)),
            "label": "DDoS",
        })

    for _ in range(counts["BruteForce"]):
        dst_p = int(rng.choice([21, 22, 3389]))
        rows.append({
            "packet_size": float(rng.integers(64, 180)),
            "protocol_code": 1.0,
            "src_port": float(rng.integers(40000, 62000)),
            "dst_port": float(dst_p),
            "is_well_known_port": 1.0 if dst_p < 1024 else 0.0,
            "is_high_risk_port": 1.0 if dst_p in HIGH_RISK_PORTS else 0.0,
            "flag_syn": 0.0,
            "flag_ack": 1.0,
            "flag_rst": 0.0,
            "flag_fin_psh_urg": 1.0,
            "direction_code": 1.0,
            "rate_hint": float(rng.uniform(10.0, 35.0)),
            "label": "BruteForce",
        })

    for _ in range(counts["C2_Suspicious"]):
        dst_p = int(rng.choice([4444, 5555, 6667, 1337, 31337]))
        rows.append({
            "packet_size": float(rng.integers(1520, 2400)),
            "protocol_code": 1.0,
            "src_port": float(rng.integers(45000, 65000)),
            "dst_port": float(dst_p),
            "is_well_known_port": 0.0,
            "is_high_risk_port": 1.0,
            "flag_syn": 0.0,
            "flag_ack": 1.0,
            "flag_rst": 0.0,
            "flag_fin_psh_urg": 1.0,
            "direction_code": 2.0,
            "rate_hint": float(rng.uniform(2.0, 15.0)),
            "label": "C2_Suspicious",
        })

    return pd.DataFrame(rows)


def normalize_external_dataset(df: pd.DataFrame) -> pd.DataFrame:
    """
    Attempt to map common public NIDS CSV schemas (CIC-IDS2017, UNSW-NB15, NSL-KDD,
    or our normalized schema) into FEATURE_NAMES + 'label'.
    """
    cols = {c.strip().lower(): c for c in df.columns}
    if all(f in df.columns for f in FEATURE_NAMES) and "label" in df.columns:
        return df[FEATURE_NAMES + ["label"]].dropna()

    # Find label column
    label_col = None
    for candidate in ("label", "attack_cat", "class", "category"):
        if candidate in cols:
            label_col = cols[candidate]
            break
    if not label_col:
        raise ValueError("CSV dataset must contain a 'label', 'attack_cat', or 'class' column.")

    out = pd.DataFrame()
    # Map packet size
    for c in ("packet_size", "pkt_len", "total length of fwd packets", "sbytes", "src_bytes", "fwd packet length mean"):
        if c in cols:
            out["packet_size"] = pd.to_numeric(df[cols[c]], errors="coerce").fillna(64).clip(0, 65535)
            break
    if "packet_size" not in out:
        out["packet_size"] = 256.0

    # Map protocol
    if "protocol" in cols:
        proto_raw = df[cols["protocol"]].astype(str).str.upper()
        out["protocol_code"] = proto_raw.map(lambda p: 1.0 if "TCP" in p or p == "6" else (2.0 if "UDP" in p or p == "17" else (3.0 if "ICMP" in p or p == "1" else 0.0)))
    elif "proto" in cols:
        proto_raw = df[cols["proto"]].astype(str).str.upper()
        out["protocol_code"] = proto_raw.map(lambda p: 1.0 if "TCP" in p else (2.0 if "UDP" in p else (3.0 if "ICMP" in p else 0.0)))
    else:
        out["protocol_code"] = 1.0

    # Ports
    dst_port_col = cols.get("dst_port") or cols.get("destination port") or cols.get("dsport")
    src_port_col = cols.get("src_port") or cols.get("source port") or cols.get("sport")
    out["src_port"] = pd.to_numeric(df[src_port_col], errors="coerce").fillna(0) if src_port_col else 0.0
    out["dst_port"] = pd.to_numeric(df[dst_port_col], errors="coerce").fillna(0) if dst_port_col else 80.0
    out["is_well_known_port"] = ((out["dst_port"] > 0) & (out["dst_port"] < 1024)).astype(float)
    out["is_high_risk_port"] = out["dst_port"].isin(HIGH_RISK_PORTS).astype(float)

    # Flags
    syn_col = cols.get("syn flag count") or cols.get("flag_syn")
    ack_col = cols.get("ack flag count") or cols.get("flag_ack")
    rst_col = cols.get("rst flag count") or cols.get("flag_rst")
    psh_col = cols.get("psh flag count") or cols.get("flag_fin_psh_urg")
    out["flag_syn"] = (pd.to_numeric(df[syn_col], errors="coerce").fillna(0) > 0).astype(float) if syn_col else 0.0
    out["flag_ack"] = (pd.to_numeric(df[ack_col], errors="coerce").fillna(0) > 0).astype(float) if ack_col else 1.0
    out["flag_rst"] = (pd.to_numeric(df[rst_col], errors="coerce").fillna(0) > 0).astype(float) if rst_col else 0.0
    out["flag_fin_psh_urg"] = (pd.to_numeric(df[psh_col], errors="coerce").fillna(0) > 0).astype(float) if psh_col else 0.0
    out["direction_code"] = 1.0

    rate_col = cols.get("flow packets/s") or cols.get("rate") or cols.get("count") or cols.get("rate_hint")
    out["rate_hint"] = pd.to_numeric(df[rate_col], errors="coerce").fillna(1.0).clip(0, 1000) if rate_col else 1.0

    raw_labels = df[label_col].astype(str).str.strip()
    out["label"] = raw_labels.map(lambda x: "Normal" if x.lower() in ("benign", "normal", "0", "0.0") else x)
    return out.replace([np.inf, -np.inf], np.nan).dropna()


class MLModelManager:
    """Manages training, evaluation, persistence, and inference of NIDS ML models."""

    def __init__(self, models_dir: str | Path) -> None:
        self.models_dir = Path(models_dir)
        self.models_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.rf_model: Pipeline | None = None
        self.dt_model: Pipeline | None = None
        self.if_model: Pipeline | None = None
        self.metrics: dict[str, Any] = {}
        self.load_models()

    def load_models(self) -> bool:
        rf_path = self.models_dir / "random_forest.joblib"
        dt_path = self.models_dir / "decision_tree.joblib"
        if_path = self.models_dir / "isolation_forest.joblib"
        metrics_path = self.models_dir / "metrics.json"

        with self._lock:
            if rf_path.exists() and dt_path.exists() and if_path.exists():
                self.rf_model = joblib.load(rf_path)
                self.dt_model = joblib.load(dt_path)
                self.if_model = joblib.load(if_path)
                if metrics_path.exists():
                    self.metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
                return True
        return False

    def is_ready(self) -> bool:
        return self.rf_model is not None and self.dt_model is not None and self.if_model is not None

    def train(self, dataset_path: str | None = None, n_synthetic: int = 2400) -> dict[str, Any]:
        """Train Random Forest, Decision Tree, and Isolation Forest models and persist artifacts."""
        if dataset_path and os.path.exists(dataset_path):
            raw_df = pd.read_csv(dataset_path, nrows=50000)
            df = normalize_external_dataset(raw_df)
            dataset_source = f"CSV ({os.path.basename(dataset_path)})"
        else:
            df = generate_synthetic_benchmark_dataset(n_samples=n_synthetic)
            dataset_source = "Synthetic Benchmark Dataset (Controlled Educational Baseline)"

        X = df[FEATURE_NAMES].values
        y = df["label"].values

        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.25, random_state=42, stratify=y if len(np.unique(y)) > 1 else None
        )

        rf_pipe = Pipeline([
            ("scaler", StandardScaler()),
            ("clf", RandomForestClassifier(n_estimators=120, max_depth=14, random_state=42, n_jobs=-1)),
        ])
        dt_pipe = Pipeline([
            ("scaler", StandardScaler()),
            ("clf", DecisionTreeClassifier(max_depth=12, random_state=42)),
        ])

        rf_pipe.fit(X_train, y_train)
        dt_pipe.fit(X_train, y_train)

        # Train Isolation Forest primarily on Normal baseline traffic
        normal_mask = y_train == "Normal"
        X_normal = X_train[normal_mask] if np.any(normal_mask) else X_train
        if_pipe = Pipeline([
            ("scaler", StandardScaler()),
            ("clf", IsolationForest(n_estimators=100, contamination=0.08, random_state=42)),
        ])
        if_pipe.fit(X_normal)

        labels = sorted(list(set(y_test) | set(rf_pipe.predict(X_test))))

        def _eval_supervised(model: Pipeline) -> dict[str, Any]:
            preds = model.predict(X_test)
            cm = confusion_matrix(y_test, preds, labels=labels)
            return {
                "accuracy": round(float(accuracy_score(y_test, preds)), 4),
                "precision": round(float(precision_score(y_test, preds, average="weighted", zero_division=0)), 4),
                "recall": round(float(recall_score(y_test, preds, average="weighted", zero_division=0)), 4),
                "f1_score": round(float(f1_score(y_test, preds, average="weighted", zero_division=0)), 4),
                "confusion_matrix": cm.tolist(),
                "labels": labels,
            }

        # Evaluate Isolation Forest binary anomaly detection (Normal vs Suspicious)
        y_test_bin = np.where(y_test == "Normal", 1, -1)
        if_preds = if_pipe.predict(X_test)
        if_cm = confusion_matrix(y_test_bin, if_preds, labels=[1, -1])

        metrics = {
            "dataset_source": dataset_source,
            "sample_count": int(len(df)),
            "train_count": int(len(X_train)),
            "test_count": int(len(X_test)),
            "feature_names": FEATURE_NAMES,
            "trained_at": datetime.now(timezone.utc).isoformat(),
            "models": {
                "random_forest": _eval_supervised(rf_pipe),
                "decision_tree": _eval_supervised(dt_pipe),
                "isolation_forest": {
                    "accuracy": round(float(accuracy_score(y_test_bin, if_preds)), 4),
                    "precision": round(float(precision_score(y_test_bin, if_preds, pos_label=-1, zero_division=0)), 4),
                    "recall": round(float(recall_score(y_test_bin, if_preds, pos_label=-1, zero_division=0)), 4),
                    "f1_score": round(float(f1_score(y_test_bin, if_preds, pos_label=-1, zero_division=0)), 4),
                    "confusion_matrix": if_cm.tolist(),
                    "labels": ["Normal", "Anomaly"],
                },
            },
        }

        with self._lock:
            self.rf_model = rf_pipe
            self.dt_model = dt_pipe
            self.if_model = if_pipe
            self.metrics = metrics
            joblib.dump(rf_pipe, self.models_dir / "random_forest.joblib")
            joblib.dump(dt_pipe, self.models_dir / "decision_tree.joblib")
            joblib.dump(if_pipe, self.models_dir / "isolation_forest.joblib")
            (self.models_dir / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")

        return metrics

    def predict(
        self,
        packet_meta: dict[str, Any],
        model_name: str = "random_forest",
        rate_hint: float = 1.0,
    ) -> dict[str, Any]:
        """Predict traffic class and anomaly score for a single packet metadata dict."""
        if not self.is_ready():
            self.train()

        features = np.array([extract_features_from_packet(packet_meta, rate_hint=rate_hint)])

        with self._lock:
            rf = self.rf_model
            dt = self.dt_model
            if_mod = self.if_model

        chosen = dt if model_name == "decision_tree" else rf
        assert chosen is not None and if_mod is not None

        label = str(chosen.predict(features)[0])
        if hasattr(chosen, "predict_proba"):
            proba = chosen.predict_proba(features)[0]
            confidence = float(np.max(proba))
        else:
            confidence = 0.8

        # Isolation Forest anomaly score (convert decision_function so higher = more anomalous 0..1)
        raw_df = float(if_mod.decision_function(features)[0])
        anomaly_score = float(np.clip(0.5 - raw_df, 0.0, 1.0))
        if_flag = int(if_mod.predict(features)[0]) == -1

        is_anomaly = (label != "Normal") or if_flag
        return {
            "model_name": model_name if model_name in ("random_forest", "decision_tree") else "random_forest",
            "prediction_label": label,
            "is_anomaly": bool(is_anomaly),
            "isolation_forest_anomaly": bool(if_flag),
            "anomaly_score": round(anomaly_score, 4),
            "confidence": round(confidence, 4),
            "features": dict(zip(FEATURE_NAMES, [float(v) for v in features[0]])),
        }

    def predict_batch(
        self,
        packet_metas: list[dict[str, Any]],
        rate_hints: list[float] | None = None,
        model_name: str = "random_forest",
    ) -> list[dict[str, Any]]:
        """Vectorized batch inference for high-throughput packet processing."""
        if not packet_metas:
            return []
        if not self.is_ready():
            self.train()

        hints = rate_hints if rate_hints is not None else [1.0] * len(packet_metas)
        matrix = np.array([
            extract_features_from_packet(pkt, rate_hint=h)
            for pkt, h in zip(packet_metas, hints)
        ])

        with self._lock:
            rf = self.rf_model
            dt = self.dt_model
            if_mod = self.if_model

        chosen = dt if model_name == "decision_tree" else rf
        assert chosen is not None and if_mod is not None

        labels = chosen.predict(matrix)
        if hasattr(chosen, "predict_proba"):
            probas = np.max(chosen.predict_proba(matrix), axis=1)
        else:
            probas = np.full(len(packet_metas), 0.8)

        raw_dfs = if_mod.decision_function(matrix)
        anomaly_scores = np.clip(0.5 - raw_dfs, 0.0, 1.0)
        if_flags = if_mod.predict(matrix) == -1

        used_name = model_name if model_name in ("random_forest", "decision_tree") else "random_forest"
        results: list[dict[str, Any]] = []
        for idx in range(len(packet_metas)):
            lbl = str(labels[idx])
            if_flag = bool(if_flags[idx])
            results.append({
                "model_name": used_name,
                "prediction_label": lbl,
                "is_anomaly": bool((lbl != "Normal") or if_flag),
                "isolation_forest_anomaly": if_flag,
                "anomaly_score": round(float(anomaly_scores[idx]), 4),
                "confidence": round(float(probas[idx]), 4),
                "features": dict(zip(FEATURE_NAMES, [float(v) for v in matrix[idx]])),
            })
        return results


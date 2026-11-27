"""Packet Capture, PCAP Analysis, and Controlled Simulation Session Manager."""

from __future__ import annotations

import json
import os
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any

from flask import Flask

from app.detection.engine import detection_engine
from app.extensions import db, socketio
from app.ml.pipeline import MLModelManager
from app.models import (
    ModelPrediction,
    MonitoringSession,
    NetworkPacket,
    NetworkSession,
    utc_now,
)
from app.packet_capture.parser import (
    SCAPY_AVAILABLE,
    check_live_capture_capability,
    extract_packet_metadata,
    parse_pcap_file,
)
from app.packet_capture.simulator import generate_normal_packet, generate_scenario_burst
from app.utils.security import record_audit_log

try:
    from scapy.all import AsyncSniffer
except Exception:  # pragma: no cover
    AsyncSniffer = None  # type: ignore


class PacketCaptureManager:
    """Coordinates active capture/simulation sessions, DB persistence, ML scoring, and Socket.IO broadcasts."""

    def __init__(self) -> None:
        self._app: Flask | None = None
        self._ml_manager: MLModelManager | None = None
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._pause_event = threading.Event()
        self._worker_thread: threading.Thread | None = None
        self._sniffer: Any = None
        self._active_session_id: int | None = None
        self._recent_rate_window: dict[str, deque[float]] = defaultdict(deque)

    def init_app(self, app: Flask, ml_manager: MLModelManager) -> None:
        self._app = app
        self._ml_manager = ml_manager

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            session_id = self._active_session_id
        session_obj = None
        if session_id and self._app:
            with self._app.app_context():
                s = db.session.get(MonitoringSession, session_id)
                session_obj = s.to_dict() if s else None
        live_ok, live_msg = check_live_capture_capability()
        return {
            "active": session_obj is not None and session_obj["status"] in ("RUNNING", "PAUSED"),
            "paused": self._pause_event.is_set(),
            "active_session": session_obj,
            "live_capture_supported": live_ok,
            "live_capability_message": live_msg,
        }

    def _compute_rate_hint(self, src_ip: str, now_ts: float) -> float:
        dq = self._recent_rate_window[src_ip]
        dq.append(now_ts)
        cutoff = now_ts - 10.0
        while dq and dq[0] < cutoff:
            dq.popleft()
        return float(len(dq))

    def _process_packet_batch(
        self,
        session_id: int,
        packet_metas: list[dict[str, Any]],
        auth_events: list[dict[str, Any]] | None = None,
        run_ml: bool = True,
    ) -> dict[str, Any]:
        """Persist packet metadata, update flows, run detection engine + ML, and emit Socket.IO events."""
        session = db.session.get(MonitoringSession, session_id)
        if not session:
            return {"packets_processed": 0, "alerts_created": 0}

        new_alerts_payload: list[dict[str, Any]] = []
        recent_packets_payload: list[dict[str, Any]] = []
        alerts_created = 0

        rate_hints: list[float] = []
        timestamps: list[datetime] = []
        for meta in packet_metas:
            ts = meta.get("timestamp") or utc_now()
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            timestamps.append(ts)
            rate_hints.append(self._compute_rate_hint(meta["src_ip"], ts.timestamp()))

        ml_preds: list[dict[str, Any]] = []
        if run_ml and self._ml_manager is not None and packet_metas:
            ml_preds = self._ml_manager.predict_batch(packet_metas, rate_hints=rate_hints, model_name="random_forest")

        for idx, meta in enumerate(packet_metas):
            ts = timestamps[idx]

            # Evaluate detection engine
            triggered = detection_engine.evaluate_packet(meta, monitoring_session_id=session_id)
            is_suspicious = len(triggered) > 0

            pkt_row = NetworkPacket(
                session_id=session_id,
                timestamp=ts,
                src_ip=meta["src_ip"],
                dst_ip=meta["dst_ip"],
                src_port=meta.get("src_port"),
                dst_port=meta.get("dst_port"),
                protocol=meta.get("protocol", "OTHER"),
                packet_size=int(meta.get("packet_size", 0)),
                direction=meta.get("direction", "INTERNAL"),
                tcp_flags=meta.get("tcp_flags"),
                info_summary=meta.get("info_summary"),
                is_suspicious=is_suspicious,
                source_type=meta.get("source_type", session.mode),
            )
            db.session.add(pkt_row)
            db.session.flush()

            # Upsert 5-tuple NetworkSession
            flow = NetworkSession.query.filter_by(
                monitoring_session_id=session_id,
                src_ip=pkt_row.src_ip,
                dst_ip=pkt_row.dst_ip,
                src_port=pkt_row.src_port,
                dst_port=pkt_row.dst_port,
                protocol=pkt_row.protocol,
            ).first()
            if flow:
                flow.packet_count += 1
                flow.byte_count += pkt_row.packet_size
                flow.last_seen = ts
                if is_suspicious:
                    flow.status = "FLAGGED"
            else:
                db.session.add(
                    NetworkSession(
                        monitoring_session_id=session_id,
                        src_ip=pkt_row.src_ip,
                        dst_ip=pkt_row.dst_ip,
                        src_port=pkt_row.src_port,
                        dst_port=pkt_row.dst_port,
                        protocol=pkt_row.protocol,
                        packet_count=1,
                        byte_count=pkt_row.packet_size,
                        first_seen=ts,
                        last_seen=ts,
                        status="FLAGGED" if is_suspicious else "ACTIVE",
                    )
                )

            # ML prediction (explicitly tracked as model prediction, distinct from confirmed alerts)
            if ml_preds:
                pred = ml_preds[idx]
                db.session.add(
                    ModelPrediction(
                        packet_id=pkt_row.id,
                        monitoring_session_id=session_id,
                        model_name=pred["model_name"],
                        prediction_label=pred["prediction_label"],
                        is_anomaly=pred["is_anomaly"],
                        anomaly_score=pred["anomaly_score"],
                        confidence=pred["confidence"],
                        features_json=json.dumps(pred["features"]),
                        confirmed_incident=bool(is_suspicious),
                    )
                )

            for alert_obj, is_new in triggered:
                if is_new:
                    alerts_created += 1
                    new_alerts_payload.append(alert_obj.to_dict())

            if len(recent_packets_payload) < 25:
                recent_packets_payload.append(pkt_row.to_dict())

        # Explicit auth-log events (for legitimate Brute Force detection)
        for auth_evt in auth_events or []:
            res = detection_engine.evaluate_auth_event(auth_evt, monitoring_session_id=session_id)
            if res:
                alert_obj, is_new = res
                if is_new:
                    alerts_created += 1
                    new_alerts_payload.append(alert_obj.to_dict())

        session.packets_captured += len(packet_metas)
        session.alerts_generated += alerts_created
        db.session.commit()

        # Emit real-time Socket.IO updates
        if recent_packets_payload:
            socketio.emit("packet_batch", {"session_id": session_id, "packets": recent_packets_payload})
        for alert_dict in new_alerts_payload:
            socketio.emit("new_alert", alert_dict)
        socketio.emit(
            "monitoring_update",
            {
                "session": session.to_dict(),
                "last_update": utc_now().isoformat(),
            },
        )
        return {"packets_processed": len(packet_metas), "alerts_created": alerts_created}

    def start_simulation(
        self,
        *,
        user_id: int | None,
        scenario: str = "mixed_soc_drill",
        packet_limit: int = 2000,
    ) -> MonitoringSession:
        """Start background controlled simulation session producing realistic metadata."""
        self.stop_active_session(user_id=user_id)
        with self._lock:
            self._stop_event.clear()
            self._pause_event.clear()
            session = MonitoringSession(
                mode="SIMULATION",
                interface_name=f"virtual-sim ({scenario})",
                status="RUNNING",
                started_by=user_id,
                packet_limit=packet_limit,
                notes=f"Controlled simulation scenario: {scenario}",
            )
            db.session.add(session)
            db.session.flush()
            self._active_session_id = session.id
            record_audit_log(
                action="MONITORING_STARTED",
                resource_type="monitoring_session",
                resource_id=session.id,
                details=f"Started SIMULATION monitoring ({scenario})",
            )
            db.session.commit()

            # On serverless runtimes (Vercel), run the controlled scenario burst synchronously
            # so packets, alerts, and ML predictions are persisted before the HTTP response returns.
            if os.getenv("VERCEL") == "1":
                pkts, auths = generate_scenario_burst(scenario)
                self._process_packet_batch(session.id, pkts[:packet_limit], auth_events=auths, run_ml=True)
                session.status = "COMPLETED"
                session.ended_at = utc_now()
                db.session.commit()
                self._active_session_id = None
                return session

            def _sim_loop(sess_id: int, scen: str, limit: int):
                assert self._app is not None
                first_tick = True
                while not self._stop_event.is_set():
                    if self._pause_event.is_set():
                        time.sleep(0.4)
                        continue
                    with self._app.app_context():
                        curr = db.session.get(MonitoringSession, sess_id)
                        if not curr or curr.status not in ("RUNNING", "PAUSED") or curr.packets_captured >= limit:
                            if curr and curr.status == "RUNNING":
                                curr.status = "COMPLETED"
                                curr.ended_at = utc_now()
                                db.session.commit()
                            break
                        if first_tick:
                            pkts, auths = generate_scenario_burst(scen)
                            first_tick = False
                        else:
                            pkts = [generate_normal_packet() for _ in range(6)]
                            auths = []
                        self._process_packet_batch(sess_id, pkts, auth_events=auths, run_ml=True)
                    time.sleep(1.5)

            self._worker_thread = threading.Thread(
                target=_sim_loop,
                args=(session.id, scenario, packet_limit),
                daemon=True,
            )
            self._worker_thread.start()
            return session

    def start_live_capture(
        self,
        *,
        user_id: int | None,
        interface_name: str,
        packet_limit: int = 5000,
    ) -> MonitoringSession:
        """Start Scapy AsyncSniffer live capture on an authorized interface."""
        live_ok, reason = check_live_capture_capability()
        if not live_ok or not SCAPY_AVAILABLE or AsyncSniffer is None:
            raise RuntimeError(reason)

        self.stop_active_session(user_id=user_id)
        with self._lock:
            self._stop_event.clear()
            self._pause_event.clear()
            session = MonitoringSession(
                mode="LIVE",
                interface_name=interface_name,
                status="RUNNING",
                started_by=user_id,
                packet_limit=packet_limit,
                notes="Authorized live interface metadata capture",
            )
            db.session.add(session)
            db.session.flush()
            self._active_session_id = session.id
            record_audit_log(
                action="MONITORING_STARTED",
                resource_type="monitoring_session",
                resource_id=session.id,
                details=f"Started LIVE capture on interface '{interface_name}'",
            )
            db.session.commit()

            buffer: list[dict[str, Any]] = []
            buffer_lock = threading.Lock()

            def _on_pkt(pkt):
                if self._stop_event.is_set() or self._pause_event.is_set():
                    return
                meta = extract_packet_metadata(pkt, source_type="LIVE")
                if meta:
                    with buffer_lock:
                        buffer.append(meta)

            try:
                sniffer = AsyncSniffer(iface=interface_name or None, prn=_on_pkt, store=False)
                sniffer.start()
                self._sniffer = sniffer
            except Exception as exc:
                session.status = "ERROR"
                session.ended_at = utc_now()
                session.notes = f"Live capture error: {exc}"
                db.session.commit()
                self._active_session_id = None
                raise RuntimeError(f"Failed to start live capture: {exc}") from exc

            def _flush_loop(sess_id: int, limit: int):
                assert self._app is not None
                while not self._stop_event.is_set():
                    time.sleep(1.0)
                    batch: list[dict[str, Any]] = []
                    with buffer_lock:
                        if buffer:
                            batch = buffer[:100]
                            del buffer[:100]
                    if batch:
                        with self._app.app_context():
                            curr = db.session.get(MonitoringSession, sess_id)
                            if not curr or curr.packets_captured >= limit:
                                self._stop_event.set()
                                break
                            self._process_packet_batch(sess_id, batch, run_ml=True)

            self._worker_thread = threading.Thread(target=_flush_loop, args=(session.id, packet_limit), daemon=True)
            self._worker_thread.start()
            return session

    def analyze_pcap(
        self,
        *,
        user_id: int | None,
        filepath: str,
        filename: str,
        packet_limit: int = 5000,
    ) -> dict[str, Any]:
        """Parse an uploaded PCAP file and run full detection + ML pipeline."""
        packets = parse_pcap_file(filepath, max_packets=packet_limit)
        session = MonitoringSession(
            mode="PCAP",
            pcap_filename=filename,
            status="RUNNING",
            started_by=user_id,
            packet_limit=packet_limit,
            notes=f"PCAP offline forensic analysis: {filename}",
        )
        db.session.add(session)
        db.session.flush()

        result = self._process_packet_batch(session.id, packets, run_ml=True)
        session.status = "COMPLETED"
        session.ended_at = utc_now()
        record_audit_log(
            action="PCAP_ANALYZED",
            resource_type="monitoring_session",
            resource_id=session.id,
            details=f"Analyzed PCAP '{filename}' ({result['packets_processed']} packets, {result['alerts_created']} alerts)",
        )
        db.session.commit()
        return {"session": session.to_dict(), **result}

    def pause_active_session(self) -> MonitoringSession | None:
        with self._lock:
            sess_id = self._active_session_id
        if not sess_id:
            return None
        self._pause_event.set()
        session = db.session.get(MonitoringSession, sess_id)
        if session and session.status == "RUNNING":
            session.status = "PAUSED"
            session.paused_at = utc_now()
            record_audit_log(action="MONITORING_PAUSED", resource_type="monitoring_session", resource_id=sess_id)
            db.session.commit()
            socketio.emit("monitoring_update", {"session": session.to_dict(), "last_update": utc_now().isoformat()})
        return session

    def resume_active_session(self) -> MonitoringSession | None:
        with self._lock:
            sess_id = self._active_session_id
        if not sess_id:
            return None
        self._pause_event.clear()
        session = db.session.get(MonitoringSession, sess_id)
        if session and session.status == "PAUSED":
            session.status = "RUNNING"
            record_audit_log(action="MONITORING_RESUMED", resource_type="monitoring_session", resource_id=sess_id)
            db.session.commit()
            socketio.emit("monitoring_update", {"session": session.to_dict(), "last_update": utc_now().isoformat()})
        return session

    def stop_active_session(self, user_id: int | None = None) -> MonitoringSession | None:
        worker = None
        with self._lock:
            sess_id = self._active_session_id
            self._stop_event.set()
            self._pause_event.clear()
            if self._sniffer is not None:
                try:
                    self._sniffer.stop()
                except Exception:
                    pass
                self._sniffer = None
            worker = self._worker_thread
            self._worker_thread = None
            self._active_session_id = None

        if worker is not None and worker.is_alive() and threading.current_thread() != worker:
            worker.join(timeout=8.0)

        if not sess_id:
            return None
        session = db.session.get(MonitoringSession, sess_id)
        if session and session.status in ("RUNNING", "PAUSED"):
            session.status = "STOPPED"
            session.ended_at = utc_now()
            record_audit_log(
                action="MONITORING_STOPPED",
                resource_type="monitoring_session",
                resource_id=sess_id,
                details=f"Stopped session {sess_id}",
            )
            db.session.commit()
            socketio.emit("monitoring_update", {"session": session.to_dict(), "last_update": utc_now().isoformat()})
        return session


capture_manager = PacketCaptureManager()


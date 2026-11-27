"""Independent Intrusion Detection Engine: Heuristics, Signatures, Reputation & Correlation."""

from __future__ import annotations

import json
import threading
import uuid
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any

from app.extensions import db
from app.models import DetectionRule, SecurityAlert, SuspiciousIP, SystemSetting, utc_now


class IntrusionDetectionEngine:
    """
    Stateful sliding-window & signature-based intrusion detection engine.
    Thread-safe and decoupled from packet capture so it works identically for
    live capture, PCAP analysis, simulation mode, and unit tests.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # Sliding windows keyed by IP/pair
        self._port_scan_history: dict[str, deque[tuple[float, int]]] = defaultdict(deque)
        self._syn_scan_history: dict[str, deque[tuple[float, int]]] = defaultdict(deque)
        self._dos_history: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._ddos_history: dict[str, deque[tuple[float, str]]] = defaultdict(deque)
        self._icmp_history: dict[str, deque[float]] = defaultdict(deque)
        self._brute_force_history: dict[tuple[str, str, int], deque[tuple[float, str]]] = defaultdict(deque)

    def reset_state(self) -> None:
        with self._lock:
            self._port_scan_history.clear()
            self._syn_scan_history.clear()
            self._dos_history.clear()
            self._ddos_history.clear()
            self._icmp_history.clear()
            self._brute_force_history.clear()

    @staticmethod
    def _get_thresholds() -> dict[str, int]:
        defaults = {
            "alert_cooldown_seconds": 60,
            "port_scan_threshold_ports": 12,
            "port_scan_window_seconds": 30,
            "dos_packet_threshold": 150,
            "dos_window_seconds": 10,
            "ddos_source_threshold": 8,
            "ddos_packet_threshold": 200,
            "ddos_window_seconds": 10,
            "brute_force_threshold": 5,
            "brute_force_window_seconds": 60,
        }
        try:
            settings = SystemSetting.query.filter(SystemSetting.key.in_(list(defaults.keys()))).all()
            for setting in settings:
                defaults[setting.key] = int(setting.parsed_value())
        except Exception:
            pass
        return defaults

    @staticmethod
    def _prune_deque(dq: deque, cutoff: float) -> None:
        while dq and dq[0][0] if isinstance(dq[0], tuple) else (dq and dq[0] < cutoff):
            if isinstance(dq[0], tuple):
                if dq[0][0] < cutoff:
                    dq.popleft()
                else:
                    break
            else:
                if dq[0] < cutoff:
                    dq.popleft()
                else:
                    break

    def _check_allow_block_lists(self, src_ip: str, dst_ip: str) -> tuple[bool, SuspiciousIP | None]:
        """Returns (is_allowlisted, blocklist_entry_or_none)."""
        entries = SuspiciousIP.query.filter(SuspiciousIP.ip_address.in_([src_ip, dst_ip])).all()
        by_ip = {e.ip_address: e for e in entries}
        src_entry = by_ip.get(src_ip)
        if src_entry and src_entry.list_type == "ALLOWLIST":
            return True, None
        if src_entry and src_entry.list_type in ("BLOCKLIST", "WATCHLIST"):
            return False, src_entry
        dst_entry = by_ip.get(dst_ip)
        if dst_entry and dst_entry.list_type == "BLOCKLIST":
            return False, dst_entry
        return False, None

    def _upsert_alert(
        self,
        *,
        title: str,
        attack_category: str,
        severity: str,
        src_ip: str,
        dst_ip: str,
        src_port: int | None,
        dst_port: int | None,
        protocol: str,
        detection_method: str,
        rule: DetectionRule | None,
        rule_code: str,
        rule_name: str,
        confidence_score: float,
        evidence: dict[str, Any],
        recommended_response: str,
        monitoring_session_id: int | None,
        cooldown_seconds: int,
        event_time: datetime,
    ) -> tuple[SecurityAlert, bool]:
        """
        Correlate alert using cooldown window so bursts update occurrence_count
        instead of spamming duplicate rows. Returns (alert, is_new).
        """
        correlation_key = f"{attack_category}:{rule_code}:{src_ip}->{dst_ip}"
        if event_time.tzinfo is None:
            event_time = event_time.replace(tzinfo=timezone.utc)

        cutoff = event_time - timedelta(seconds=cooldown_seconds)
        existing = (
            SecurityAlert.query.filter(
                SecurityAlert.correlation_key == correlation_key,
                SecurityAlert.status.in_(["Open", "Acknowledged", "Under Investigation"]),
                SecurityAlert.last_seen >= cutoff,
            )
            .order_by(SecurityAlert.last_seen.desc())
            .first()
        )

        if existing:
            existing.occurrence_count += 1
            existing.last_seen = event_time
            existing.confidence_score = max(existing.confidence_score, confidence_score)
            merged = existing.get_evidence()
            merged.update(evidence)
            merged["correlated_events"] = existing.occurrence_count
            existing.evidence = json.dumps(merged)
            return existing, False

        alert = SecurityAlert(
            alert_uid=f"ALT-{uuid.uuid4().hex[:10].upper()}",
            title=title[:180],
            attack_category=attack_category,
            severity=severity,
            status="Open",
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            detection_method=detection_method,
            rule_id=rule.id if rule else None,
            rule_code=rule_code,
            rule_name=rule_name,
            confidence_score=confidence_score,
            evidence=json.dumps(evidence),
            recommended_response=recommended_response,
            correlation_key=correlation_key,
            occurrence_count=1,
            first_seen=event_time,
            last_seen=event_time,
            monitoring_session_id=monitoring_session_id,
        )
        db.session.add(alert)
        db.session.flush()

        # Recommend suspicious IP watchlist entry if not already allowlisted
        self._record_suspicious_ip_recommendation(src_ip, severity, f"{attack_category}: {title}")
        return alert, True

    @staticmethod
    def _record_suspicious_ip_recommendation(ip_addr: str, severity: str, reason: str) -> None:
        if severity not in ("Critical", "High", "Medium"):
            return
        entry = SuspiciousIP.query.filter_by(ip_address=ip_addr).first()
        if entry:
            if entry.list_type == "ALLOWLIST":
                return
            entry.hit_count += 1
            entry.last_seen = utc_now()
            return
        db.session.add(
            SuspiciousIP(
                ip_address=ip_addr,
                list_type="WATCHLIST",
                threat_level=severity,
                reason=reason[:500],
                source="DETECTION",
                hit_count=1,
                prevention_status="RECOMMENDED",
                proposed_command=f"netsh advfirewall firewall add rule name=\"SentinelNIDS_Block_{ip_addr}\" dir=in action=block remoteip={ip_addr}",
                rollback_command=f"netsh advfirewall firewall delete rule name=\"SentinelNIDS_Block_{ip_addr}\"",
            )
        )

    def evaluate_packet(
        self,
        packet_meta: dict[str, Any],
        monitoring_session_id: int | None = None,
    ) -> list[tuple[SecurityAlert, bool]]:
        """Evaluate a single packet metadata dictionary against heuristic & signature rules."""
        src_ip = packet_meta["src_ip"]
        dst_ip = packet_meta["dst_ip"]
        src_port = packet_meta.get("src_port")
        dst_port = packet_meta.get("dst_port")
        protocol = packet_meta.get("protocol", "OTHER")
        pkt_size = int(packet_meta.get("packet_size", 0))
        tcp_flags = packet_meta.get("tcp_flags") or ""
        ts: datetime = packet_meta.get("timestamp") or utc_now()
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        ts_epoch = ts.timestamp()

        allowlisted, block_entry = self._check_allow_block_lists(src_ip, dst_ip)
        if allowlisted:
            return []

        thresholds = self._get_thresholds()
        cooldown = thresholds["alert_cooldown_seconds"]
        rules_by_code = {r.rule_code: r for r in DetectionRule.query.filter_by(enabled=True).all()}
        alerts: list[tuple[SecurityAlert, bool]] = []

        # 1. Explicit Blocklist hit
        if block_entry and block_entry.list_type == "BLOCKLIST":
            block_entry.hit_count += 1
            block_entry.last_seen = ts
            alerts.append(
                self._upsert_alert(
                    title=f"Traffic Involving Blocklisted IP {block_entry.ip_address}",
                    attack_category="Suspicious IP",
                    severity=block_entry.threat_level if block_entry.threat_level in ("Critical", "High", "Medium", "Low") else "High",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    protocol=protocol,
                    detection_method="Reputation",
                    rule=None,
                    rule_code="REP-BLOCKLIST",
                    rule_name="Configured IP Blocklist Match",
                    confidence_score=0.97,
                    evidence={"blocklist_reason": block_entry.reason, "hit_count": block_entry.hit_count},
                    recommended_response="Verify blocklist policy and enforce perimeter drop if unauthorized.",
                    monitoring_session_id=monitoring_session_id,
                    cooldown_seconds=cooldown,
                    event_time=ts,
                )
            )

        with self._lock:
            # 2. Port Scan detection
            ps_rule = rules_by_code.get("SIG-PORT-SCAN")
            if ps_rule and dst_port is not None:
                cond = ps_rule.get_conditions()
                win = int(cond.get("window_seconds", thresholds["port_scan_window_seconds"]))
                min_ports = int(cond.get("min_unique_ports", thresholds["port_scan_threshold_ports"]))
                dq = self._port_scan_history[src_ip]
                dq.append((ts_epoch, dst_port))
                self._prune_deque(dq, ts_epoch - win)
                unique_ports = sorted({p for _, p in dq})
                if len(unique_ports) >= min_ports:
                    alerts.append(
                        self._upsert_alert(
                            title=f"Port Scan Detected from {src_ip}",
                            attack_category="Port Scan",
                            severity=ps_rule.severity,
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            src_port=src_port,
                            dst_port=dst_port,
                            protocol=protocol,
                            detection_method="Heuristic",
                            rule=ps_rule,
                            rule_code=ps_rule.rule_code,
                            rule_name=ps_rule.name,
                            confidence_score=min(0.99, ps_rule.confidence_base + 0.01 * (len(unique_ports) - min_ports)),
                            evidence={
                                "unique_ports_count": len(unique_ports),
                                "sample_ports": unique_ports[:20],
                                "window_seconds": win,
                            },
                            recommended_response=ps_rule.recommended_response,
                            monitoring_session_id=monitoring_session_id,
                            cooldown_seconds=cooldown,
                            event_time=ts,
                        )
                    )

            # 3. Single-Source DoS detection
            dos_rule = rules_by_code.get("SIG-DOS-FLOOD")
            if dos_rule:
                cond = dos_rule.get_conditions()
                win = int(cond.get("window_seconds", thresholds["dos_window_seconds"]))
                pkt_thresh = int(cond.get("packet_threshold", thresholds["dos_packet_threshold"]))
                dq_dos = self._dos_history[(src_ip, dst_ip)]
                dq_dos.append(ts_epoch)
                self._prune_deque(dq_dos, ts_epoch - win)
                if len(dq_dos) >= pkt_thresh:
                    alerts.append(
                        self._upsert_alert(
                            title=f"High-Volume DoS Traffic Indicator: {src_ip} -> {dst_ip}",
                            attack_category="DoS",
                            severity=dos_rule.severity,
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            src_port=src_port,
                            dst_port=dst_port,
                            protocol=protocol,
                            detection_method="Heuristic",
                            rule=dos_rule,
                            rule_code=dos_rule.rule_code,
                            rule_name=dos_rule.name,
                            confidence_score=dos_rule.confidence_base,
                            evidence={"packets_in_window": len(dq_dos), "window_seconds": win, "threshold": pkt_thresh},
                            recommended_response=dos_rule.recommended_response,
                            monitoring_session_id=monitoring_session_id,
                            cooldown_seconds=cooldown,
                            event_time=ts,
                        )
                    )

            # 4. Multi-Source DDoS detection
            ddos_rule = rules_by_code.get("SIG-DDOS-SPIKE")
            if ddos_rule:
                cond = ddos_rule.get_conditions()
                win = int(cond.get("window_seconds", thresholds["ddos_window_seconds"]))
                min_sources = int(cond.get("min_sources", thresholds["ddos_source_threshold"]))
                pkt_thresh = int(cond.get("packet_threshold", thresholds["ddos_packet_threshold"]))
                dq_ddos = self._ddos_history[dst_ip]
                dq_ddos.append((ts_epoch, src_ip))
                self._prune_deque(dq_ddos, ts_epoch - win)
                unique_sources = {s for _, s in dq_ddos}
                if len(unique_sources) >= min_sources and len(dq_ddos) >= pkt_thresh:
                    alerts.append(
                        self._upsert_alert(
                            title=f"DDoS Multi-Source Traffic Spike Targeting {dst_ip}",
                            attack_category="DDoS",
                            severity=ddos_rule.severity,
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            src_port=src_port,
                            dst_port=dst_port,
                            protocol=protocol,
                            detection_method="Correlation",
                            rule=ddos_rule,
                            rule_code=ddos_rule.rule_code,
                            rule_name=ddos_rule.name,
                            confidence_score=ddos_rule.confidence_base,
                            evidence={
                                "distinct_sources": len(unique_sources),
                                "sample_sources": sorted(unique_sources)[:10],
                                "packets_in_window": len(dq_ddos),
                                "window_seconds": win,
                            },
                            recommended_response=ddos_rule.recommended_response,
                            monitoring_session_id=monitoring_session_id,
                            cooldown_seconds=cooldown,
                            event_time=ts,
                        )
                    )

            # 5. ICMP Flood rule
            icmp_rule = rules_by_code.get("SIG-ICMP-FLOOD")
            if icmp_rule and protocol == "ICMP":
                cond = icmp_rule.get_conditions()
                win = int(cond.get("window_seconds", 10))
                thresh = int(cond.get("threshold", 40))
                dq_icmp = self._icmp_history[src_ip]
                dq_icmp.append(ts_epoch)
                self._prune_deque(dq_icmp, ts_epoch - win)
                if len(dq_icmp) >= thresh:
                    alerts.append(
                        self._upsert_alert(
                            title=f"High-Rate ICMP Sweep/Flood from {src_ip}",
                            attack_category="DoS",
                            severity=icmp_rule.severity,
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            src_port=None,
                            dst_port=None,
                            protocol="ICMP",
                            detection_method="Signature",
                            rule=icmp_rule,
                            rule_code=icmp_rule.rule_code,
                            rule_name=icmp_rule.name,
                            confidence_score=icmp_rule.confidence_base,
                            evidence={"icmp_packets_in_window": len(dq_icmp), "window_seconds": win},
                            recommended_response=icmp_rule.recommended_response,
                            monitoring_session_id=monitoring_session_id,
                            cooldown_seconds=cooldown,
                            event_time=ts,
                        )
                    )

        # 6. Signature rules (custom & built-in declarative packet signatures)
        for rule in rules_by_code.values():
            cond = rule.get_conditions()
            if cond.get("type") in ("port_scan", "dos", "ddos", "brute_force"):
                continue
            if rule.rule_code == "SIG-ICMP-FLOOD":
                continue

            if not self._matches_declarative_rule(cond, protocol, dst_port, src_port, tcp_flags, pkt_size):
                continue

            # If rule specifies threshold > 1 on SYN scan
            if rule.rule_code == "SIG-SYN-SCAN":
                win = int(cond.get("window_seconds", 30))
                thresh = int(cond.get("threshold", 8))
                with self._lock:
                    dq_syn = self._syn_scan_history[src_ip]
                    dq_syn.append((ts_epoch, dst_port or 0))
                    self._prune_deque(dq_syn, ts_epoch - win)
                    if len(dq_syn) < thresh:
                        continue

            alerts.append(
                self._upsert_alert(
                    title=f"{rule.name} ({src_ip} -> {dst_ip})",
                    attack_category=rule.category,
                    severity=rule.severity,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    protocol=protocol,
                    detection_method="Signature",
                    rule=rule,
                    rule_code=rule.rule_code,
                    rule_name=rule.name,
                    confidence_score=rule.confidence_base,
                    evidence={
                        "matched_conditions": cond,
                        "packet_size": pkt_size,
                        "tcp_flags": tcp_flags,
                        "dst_port": dst_port,
                    },
                    recommended_response=rule.recommended_response,
                    monitoring_session_id=monitoring_session_id,
                    cooldown_seconds=cooldown,
                    event_time=ts,
                )
            )

        return alerts

    @staticmethod
    def _matches_declarative_rule(
        cond: dict[str, Any],
        protocol: str,
        dst_port: int | None,
        src_port: int | None,
        tcp_flags: str,
        pkt_size: int,
    ) -> bool:
        if not cond:
            return False
        req_proto = cond.get("protocol")
        if req_proto and req_proto.upper() != protocol.upper():
            return False

        dst_ports = cond.get("dst_ports")
        if dst_ports is not None:
            if dst_port is None or dst_port not in dst_ports:
                return False

        src_ports = cond.get("src_ports")
        if src_ports is not None:
            if src_port is None or src_port not in src_ports:
                return False

        req_flags = cond.get("tcp_flags")
        if req_flags is not None and tcp_flags != req_flags:
            return False

        flags_any = cond.get("tcp_flags_any")
        if flags_any is not None and tcp_flags not in flags_any:
            return False

        min_size = cond.get("min_packet_size")
        if min_size is not None and pkt_size < int(min_size):
            return False

        max_size = cond.get("max_packet_size")
        if max_size is not None and pkt_size > int(max_size):
            return False

        return True

    def evaluate_auth_event(
        self,
        event: dict[str, Any],
        monitoring_session_id: int | None = None,
    ) -> tuple[SecurityAlert, bool] | None:
        """
        Evaluate explicit authentication failure events (from auth logs or authorized test events).
        Does NOT treat ordinary TCP traffic as failed login attempts.
        """
        if event.get("success", False):
            return None

        src_ip = event["src_ip"]
        dst_ip = event.get("dst_ip", "127.0.0.1")
        dst_port = int(event.get("dst_port", 22))
        service = event.get("service", "AUTH")
        username = event.get("username", "unknown")
        ts: datetime = event.get("timestamp") or utc_now()
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        ts_epoch = ts.timestamp()

        allowlisted, _ = self._check_allow_block_lists(src_ip, dst_ip)
        if allowlisted:
            return None

        thresholds = self._get_thresholds()
        bf_rule = DetectionRule.query.filter_by(rule_code="SIG-BRUTE-AUTH", enabled=True).first()
        if not bf_rule:
            return None

        cond = bf_rule.get_conditions()
        win = int(cond.get("window_seconds", thresholds["brute_force_window_seconds"]))
        thresh = int(cond.get("threshold", thresholds["brute_force_threshold"]))

        with self._lock:
            dq = self._brute_force_history[(src_ip, dst_ip, dst_port)]
            dq.append((ts_epoch, username))
            self._prune_deque(dq, ts_epoch - win)
            fail_count = len(dq)
            usernames = sorted({u for _, u in dq})

        if fail_count >= thresh:
            return self._upsert_alert(
                title=f"Brute-Force Authentication Pattern on {service} from {src_ip}",
                attack_category="Brute Force",
                severity=bf_rule.severity,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=None,
                dst_port=dst_port,
                protocol="TCP",
                detection_method="Auth Log Correlation",
                rule=bf_rule,
                rule_code=bf_rule.rule_code,
                rule_name=bf_rule.name,
                confidence_score=min(0.99, bf_rule.confidence_base + 0.01 * (fail_count - thresh)),
                evidence={
                    "failed_attempts": fail_count,
                    "window_seconds": win,
                    "service": service,
                    "targeted_usernames": usernames[:10],
                    "event_source": event.get("source", "AUTH_LOG"),
                },
                recommended_response=bf_rule.recommended_response,
                monitoring_session_id=monitoring_session_id,
                cooldown_seconds=thresholds["alert_cooldown_seconds"],
                event_time=ts,
            )
        return None


detection_engine = IntrusionDetectionEngine()


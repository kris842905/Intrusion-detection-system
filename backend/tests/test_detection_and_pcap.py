"""Packet parsing, PCAP upload, intrusion detection rules, correlation, and allowlist tests."""

from __future__ import annotations

import io
import os
import tempfile
from scapy.all import IP, TCP, UDP, Ether, wrpcap

from app.detection.engine import detection_engine
from app.models import SecurityAlert


def _build_pcap_bytes(packets) -> bytes:
    fd, path = tempfile.mkstemp(suffix=".pcap")
    os.close(fd)
    try:
        wrpcap(path, packets)
        with open(path, "rb") as f:
            return f.read()
    finally:
        if os.path.exists(path):
            os.remove(path)


def test_normal_traffic_generates_no_alerts(client, analyst_headers):
    normal_pkts = [
        Ether() / IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=50000 + i, dport=443, flags="A")
        for i in range(10)
    ] + [
        Ether() / IP(src="192.168.1.10", dst="8.8.8.8") / UDP(sport=51000, dport=53)
    ]
    pcap_data = _build_pcap_bytes(normal_pkts)
    res = client.post(
        "/api/monitoring/pcap",
        data={"file": (io.BytesIO(pcap_data), "normal_only.pcap")},
        content_type="multipart/form-data",
        headers=analyst_headers,
    )
    assert res.status_code == 201
    body = res.get_json()
    assert body["packets_processed"] == 11
    assert body["alerts_created"] == 0


def test_pcap_port_scan_and_c2_detection_with_correlation(client, analyst_headers):
    attack_pkts = [
        Ether() / IP(src="203.0.113.55", dst="192.168.1.20") / TCP(sport=45000 + p, dport=p, flags="S")
        for p in range(100, 118)
    ] + [
        Ether() / IP(src="192.168.1.20", dst="203.0.113.200") / TCP(sport=54321, dport=4444, flags="PA")
    ]
    pcap_data = _build_pcap_bytes(attack_pkts)
    res = client.post(
        "/api/monitoring/pcap",
        data={"file": (io.BytesIO(pcap_data), "scan_and_c2.pcap")},
        content_type="multipart/form-data",
        headers=analyst_headers,
    )
    assert res.status_code == 201
    body = res.get_json()
    assert body["packets_processed"] == 19
    assert body["alerts_created"] >= 2

    alerts_res = client.get("/api/alerts", headers=analyst_headers).get_json()
    categories = {a["attack_category"] for a in alerts_res["alerts"]}
    assert "Port Scan" in categories
    assert "Suspicious IP" in categories


def test_brute_force_requires_auth_events_not_ordinary_tcp(client, analyst_headers):
    # Ordinary TCP packets to port 22 must NOT trigger Brute Force alerts
    ssh_pkts = [
        Ether() / IP(src="192.168.1.50", dst="192.168.1.10") / TCP(sport=40000 + i, dport=22, flags="PA")
        for i in range(6)
    ]
    pcap_data = _build_pcap_bytes(ssh_pkts)
    res = client.post(
        "/api/monitoring/pcap",
        data={"file": (io.BytesIO(pcap_data), "normal_ssh.pcap")},
        content_type="multipart/form-data",
        headers=analyst_headers,
    )
    assert res.status_code == 201
    assert res.get_json()["alerts_created"] == 0

    # Explicit failed auth events >= threshold (5) trigger Brute Force alert
    for idx in range(5):
        auth_res = client.post(
            "/api/alerts/auth-event",
            json={
                "src_ip": "203.0.113.99",
                "dst_ip": "192.168.1.10",
                "dst_port": 22,
                "service": "SSH",
                "username": "root",
                "success": False,
            },
            headers=analyst_headers,
        )
        assert auth_res.status_code in (200, 201)
    assert auth_res.get_json()["alert_triggered"] is True
    assert auth_res.get_json()["alert"]["attack_category"] == "Brute Force"


def test_allowlist_suppresses_alerts(app, client, analyst_headers):
    # Allowlist 203.0.113.77 first
    ip_res = client.post(
        "/api/prevention/ips",
        json={"ip_address": "203.0.113.77", "list_type": "ALLOWLIST", "reason": "Authorized scanner"},
        headers=analyst_headers,
    )
    assert ip_res.status_code == 201

    scan_pkts = [
        Ether() / IP(src="203.0.113.77", dst="192.168.1.10") / TCP(sport=40000 + p, dport=p, flags="S")
        for p in range(20, 40)
    ]
    pcap_data = _build_pcap_bytes(scan_pkts)
    res = client.post(
        "/api/monitoring/pcap",
        data={"file": (io.BytesIO(pcap_data), "allowlisted_scan.pcap")},
        content_type="multipart/form-data",
        headers=analyst_headers,
    )
    assert res.status_code == 201
    assert res.get_json()["alerts_created"] == 0
    with app.app_context():
        assert SecurityAlert.query.count() == 0


"""Controlled synthetic network metadata generator for safe demonstration & testing."""

from __future__ import annotations

import random
from datetime import datetime, timezone
from typing import Any

INTERNAL_HOSTS = ["192.168.1.10", "192.168.1.15", "192.168.1.25", "192.168.1.40", "10.0.0.12"]
EXTERNAL_SAFE_IPS = ["93.184.216.34", "151.101.1.69", "172.217.14.206", "1.1.1.1", "8.8.8.8"]
SCANNER_IPS = ["203.0.113.45", "198.51.100.77"]
BOTNET_IPS = [f"198.51.100.{i}" for i in range(10, 24)]
NORMAL_PORTS = [80, 443, 53, 123, 8443]


def generate_normal_packet() -> dict[str, Any]:
    """Generate a single benign metadata packet."""
    now = datetime.now(timezone.utc)
    proto = random.choices(["TCP", "UDP", "ICMP"], weights=[0.7, 0.25, 0.05])[0]
    outbound = random.random() < 0.55
    if outbound:
        src_ip = random.choice(INTERNAL_HOSTS)
        dst_ip = random.choice(EXTERNAL_SAFE_IPS)
        direction = "OUTBOUND"
    else:
        src_ip = random.choice(EXTERNAL_SAFE_IPS)
        dst_ip = random.choice(INTERNAL_HOSTS)
        direction = "INBOUND"

    if proto == "TCP":
        dst_port = random.choice([80, 443, 8443])
        src_port = random.randint(32768, 61000)
        tcp_flags = random.choice(["A", "PA", "SA"])
        pkt_size = random.randint(64, 1420)
    elif proto == "UDP":
        dst_port = random.choice([53, 123])
        src_port = random.randint(32768, 61000)
        tcp_flags = None
        pkt_size = random.randint(58, 512)
    else:
        dst_port = None
        src_port = None
        tcp_flags = None
        pkt_size = random.randint(64, 128)

    return {
        "timestamp": now,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": proto,
        "packet_size": pkt_size,
        "direction": direction,
        "tcp_flags": tcp_flags,
        "info_summary": f"{proto} {src_ip}:{src_port or '-'}->{dst_ip}:{dst_port or '-'} len={pkt_size}",
        "source_type": "SIMULATION",
    }


def generate_scenario_burst(scenario: str = "mixed_soc_drill") -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """
    Generate synthetic packet metadata AND optional explicit auth-failure events
    for safe educational testing without touching real external networks.
    Returns (packets, auth_events).
    """
    now = datetime.now(timezone.utc)
    packets: list[dict[str, Any]] = []
    auth_events: list[dict[str, Any]] = []

    if scenario in ("normal", "baseline"):
        for _ in range(25):
            packets.append(generate_normal_packet())
        return packets, auth_events

    if scenario in ("port_scan", "mixed_soc_drill"):
        scanner = SCANNER_IPS[0]
        target = INTERNAL_HOSTS[0]
        for port in range(20, 42):
            packets.append(
                {
                    "timestamp": now,
                    "src_ip": scanner,
                    "dst_ip": target,
                    "src_port": random.randint(40000, 60000),
                    "dst_port": port,
                    "protocol": "TCP",
                    "packet_size": 60,
                    "direction": "INBOUND",
                    "tcp_flags": "S",
                    "info_summary": f"TCP {scanner}-> {target}:{port} [S] len=60",
                    "source_type": "SIMULATION",
                }
            )

    if scenario in ("dos_flood", "mixed_soc_drill"):
        attacker = SCANNER_IPS[1]
        target = INTERNAL_HOSTS[1]
        for _ in range(165):
            packets.append(
                {
                    "timestamp": now,
                    "src_ip": attacker,
                    "dst_ip": target,
                    "src_port": random.randint(1024, 65000),
                    "dst_port": 80,
                    "protocol": "TCP",
                    "packet_size": 1460,
                    "direction": "INBOUND",
                    "tcp_flags": "S",
                    "info_summary": f"TCP {attacker}->{target}:80 [S] len=1460",
                    "source_type": "SIMULATION",
                }
            )

    if scenario in ("ddos_spike", "mixed_soc_drill"):
        target = INTERNAL_HOSTS[2]
        for idx in range(220):
            src = BOTNET_IPS[idx % len(BOTNET_IPS)]
            packets.append(
                {
                    "timestamp": now,
                    "src_ip": src,
                    "dst_ip": target,
                    "src_port": random.randint(1024, 65000),
                    "dst_port": 443,
                    "protocol": "UDP",
                    "packet_size": 1200,
                    "direction": "INBOUND",
                    "tcp_flags": None,
                    "info_summary": f"UDP {src}->{target}:443 len=1200",
                    "source_type": "SIMULATION",
                }
            )

    if scenario in ("brute_force_auth", "mixed_soc_drill"):
        src = "203.0.113.99"
        target = INTERNAL_HOSTS[0]
        for attempt in range(7):
            auth_events.append(
                {
                    "timestamp": now,
                    "src_ip": src,
                    "dst_ip": target,
                    "dst_port": 22,
                    "service": "SSH",
                    "username": random.choice(["root", "admin", "ubuntu"]),
                    "success": False,
                    "source": "SIMULATION_AUTH_LOG",
                }
            )
            packets.append(
                {
                    "timestamp": now,
                    "src_ip": src,
                    "dst_ip": target,
                    "src_port": 51000 + attempt,
                    "dst_port": 22,
                    "protocol": "TCP",
                    "packet_size": 96,
                    "direction": "INBOUND",
                    "tcp_flags": "PA",
                    "info_summary": f"TCP {src}->{target}:22 [PA] len=96",
                    "source_type": "SIMULATION",
                }
            )

    if scenario in ("c2_beacon", "mixed_soc_drill"):
        packets.append(
            {
                "timestamp": now,
                "src_ip": INTERNAL_HOSTS[3],
                "dst_ip": "203.0.113.200",
                "src_port": 52411,
                "dst_port": 4444,
                "protocol": "TCP",
                "packet_size": 1820,
                "direction": "OUTBOUND",
                "tcp_flags": "PA",
                "info_summary": f"TCP {INTERNAL_HOSTS[3]}->203.0.113.200:4444 [PA] len=1820",
                "source_type": "SIMULATION",
            }
        )

    # Mix in background normal traffic
    for _ in range(15):
        packets.append(generate_normal_packet())

    return packets, auth_events


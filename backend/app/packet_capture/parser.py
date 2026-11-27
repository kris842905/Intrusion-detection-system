"""Safe Scapy-based packet metadata extraction and PCAP file parser."""

from __future__ import annotations

import ipaddress
import os
import platform
from datetime import datetime, timezone
from typing import Any

import psutil

try:
    from scapy.all import ICMP, IP, IPv6, TCP, UDP, PcapReader, get_if_list
    SCAPY_AVAILABLE = True
except Exception:  # pragma: no cover - graceful fallback if scapy import fails
    SCAPY_AVAILABLE = False
    ICMP = IP = IPv6 = TCP = UDP = PcapReader = None  # type: ignore

    def get_if_list() -> list[str]:
        return []


def _classify_direction(src_ip: str, dst_ip: str) -> str:
    try:
        src_private = ipaddress.ip_address(src_ip).is_private
        dst_private = ipaddress.ip_address(dst_ip).is_private
    except ValueError:
        return "INTERNAL"
    if src_private and not dst_private:
        return "OUTBOUND"
    if not src_private and dst_private:
        return "INBOUND"
    return "INTERNAL"


def check_live_capture_capability() -> tuple[bool, str]:
    """Check whether live packet sniffing is supported on this host."""
    if not SCAPY_AVAILABLE:
        return False, "Scapy is not installed or failed to initialize."

    system = platform.system().lower()
    if system == "windows":
        # Check for Npcap / WinPcap driver presence
        npcap_dll = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "Npcap", "wpcap.dll")
        winpcap_dll = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "wpcap.dll")
        if not (os.path.exists(npcap_dll) or os.path.exists(winpcap_dll)):
            return False, "Npcap driver not found on Windows. Use PCAP Upload or Simulation Mode, or install Npcap with Admin privileges."
        return True, "Npcap driver detected (Administrator privileges may still be required for raw sockets)."

    # Linux / macOS
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        return False, "Live capture requires root/CAP_NET_RAW privileges. Use PCAP Upload or Simulation Mode, or run with elevated privileges."
    return True, "Live packet capture supported."


def list_network_interfaces() -> dict[str, Any]:
    """Return available network interfaces with metadata and live capture readiness."""
    live_supported, reason = check_live_capture_capability()
    stats = psutil.net_if_stats()
    addrs = psutil.net_if_addrs()
    scapy_ifaces = set(get_if_list()) if SCAPY_AVAILABLE else set()

    interfaces = []
    for name, addr_list in addrs.items():
        ipv4 = None
        mac = None
        for addr in addr_list:
            family_name = str(getattr(addr.family, "name", addr.family))
            if "AF_INET" in family_name and "6" not in family_name and not ipv4:
                ipv4 = addr.address
            elif ("AF_LINK" in family_name or "AF_PACKET" in family_name) and not mac:
                mac = addr.address
        st = stats.get(name)
        interfaces.append(
            {
                "name": name,
                "ipv4": ipv4,
                "mac": mac,
                "is_up": bool(st.isup) if st else False,
                "speed_mbps": st.speed if st else 0,
                "scapy_visible": name in scapy_ifaces or len(scapy_ifaces) > 0,
            }
        )

    return {
        "live_capture_supported": live_supported,
        "capability_message": reason,
        "interfaces": interfaces,
    }


def extract_packet_metadata(pkt: Any, source_type: str = "LIVE") -> dict[str, Any] | None:
    """
    Extract metadata ONLY from a Scapy packet.
    Never extracts or stores passwords or raw application payload contents.
    """
    if not SCAPY_AVAILABLE:
        return None

    src_ip = None
    dst_ip = None
    if pkt.haslayer(IP):
        ip_layer = pkt[IP]
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
    elif pkt.haslayer(IPv6):
        ip_layer = pkt[IPv6]
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
    else:
        return None

    protocol = "OTHER"
    src_port = None
    dst_port = None
    tcp_flags = None

    if pkt.haslayer(TCP):
        protocol = "TCP"
        tcp_layer = pkt[TCP]
        src_port = int(tcp_layer.sport)
        dst_port = int(tcp_layer.dport)
        flags_str = str(tcp_layer.flags)
        tcp_flags = flags_str if flags_str else "NONE"
    elif pkt.haslayer(UDP):
        protocol = "UDP"
        udp_layer = pkt[UDP]
        src_port = int(udp_layer.sport)
        dst_port = int(udp_layer.dport)
    elif pkt.haslayer(ICMP):
        protocol = "ICMP"

    try:
        ts = datetime.fromtimestamp(float(pkt.time), tz=timezone.utc)
    except Exception:
        ts = datetime.now(timezone.utc)

    packet_size = int(len(pkt))
    direction = _classify_direction(src_ip, dst_ip)
    port_part = f"{src_port}->{dst_port}" if src_port is not None and dst_port is not None else "no-port"
    flag_part = f" [{tcp_flags}]" if tcp_flags else ""
    info_summary = f"{protocol} {src_ip}:{port_part}{flag_part} len={packet_size}"[:255]

    return {
        "timestamp": ts,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "packet_size": packet_size,
        "direction": direction,
        "tcp_flags": tcp_flags,
        "info_summary": info_summary,
        "source_type": source_type,
    }


def parse_pcap_file(filepath: str, max_packets: int = 5000) -> list[dict[str, Any]]:
    """Safely stream metadata from a PCAP/PCAPNG file up to max_packets."""
    if not SCAPY_AVAILABLE:
        raise RuntimeError("Scapy is unavailable for PCAP parsing.")

    packets: list[dict[str, Any]] = []
    with PcapReader(filepath) as reader:
        for idx, pkt in enumerate(reader):
            if idx >= max_packets:
                break
            meta = extract_packet_metadata(pkt, source_type="PCAP")
            if meta is not None:
                packets.append(meta)
    return packets


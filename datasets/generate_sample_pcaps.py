"""Generate harmless controlled PCAP test files for offline NIDS testing."""

from pathlib import Path
from scapy.all import Ether, ICMP, IP, TCP, UDP, wrpcap

OUT_DIR = Path(__file__).resolve().parent


def generate():
    normal = [
        Ether() / IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=51000 + i, dport=443, flags="A")
        for i in range(15)
    ] + [
        Ether() / IP(src="192.168.1.15", dst="8.8.8.8") / UDP(sport=52000 + i, dport=53)
        for i in range(5)
    ]
    wrpcap(str(OUT_DIR / "sample_normal_traffic.pcap"), normal)

    mixed = list(normal)
    # Controlled horizontal port scan
    for port in range(20, 40):
        mixed.append(Ether() / IP(src="203.0.113.45", dst="192.168.1.10") / TCP(sport=44000 + port, dport=port, flags="S"))
    # Suspicious C2 port 4444 + jumbo frame
    mixed.append(Ether() / IP(src="192.168.1.40", dst="203.0.113.200") / TCP(sport=55000, dport=4444, flags="PA") / ("X" * 1600))
    # Legacy Telnet probe
    mixed.append(Ether() / IP(src="198.51.100.22", dst="192.168.1.10") / TCP(sport=48100, dport=23, flags="S"))
    wrpcap(str(OUT_DIR / "sample_mixed_attacks.pcap"), mixed)
    print(f"Generated PCAP fixtures in {OUT_DIR}")


if __name__ == "__main__":
    generate()


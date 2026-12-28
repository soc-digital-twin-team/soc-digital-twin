from pathlib import Path

import pytest
from scapy.all import Ether, IP, TCP, UDP

from module1_ingestion_ml.sniffer import (
    parse_packet,
    replay_pcap,
)

FIXTURE_DIR = (
    Path(__file__).resolve().parents[1]
    / "fixtures"
    / "pcap"
)


def test_parse_tcp_packet():
    packet = (
        Ether()
        / IP(src="192.168.0.10", dst="192.168.0.1")
        / TCP(sport=50000, dport=443, flags="S")
    )

    parsed = parse_packet(packet)

    assert parsed is not None
    assert parsed["src_ip"] == "192.168.0.10"
    assert parsed["dst_ip"] == "192.168.0.1"
    assert parsed["src_port"] == 50000
    assert parsed["dst_port"] == 443
    assert parsed["protocol"] == "TCP"
    assert parsed["flags"] == "S"


def test_parse_udp_packet():
    packet = (
        Ether()
        / IP(src="192.168.0.10", dst="8.8.8.8")
        / UDP(sport=53000, dport=53)
    )

    parsed = parse_packet(packet)

    assert parsed is not None
    assert parsed["protocol"] == "UDP"
    assert parsed["src_port"] == 53000
    assert parsed["dst_port"] == 53
    assert parsed["flags"] == ""


def test_unsupported_packet_returns_none():
    packet = Ether() / IP(src="192.168.0.10", dst="192.168.0.1")

    assert parse_packet(packet) is None


@pytest.mark.parametrize(
    ("filename", "expected_count"),
    [
        ("benign.pcap", 240),
        ("syn_flood.pcap", 500),
        ("port_scan.pcap", 120),
    ],
)
def test_replay_pcap_packet_counts(filename, expected_count):
    packets = list(replay_pcap(FIXTURE_DIR / filename))

    assert len(packets) == expected_count


def test_replay_pcap_missing_file():
    with pytest.raises(FileNotFoundError):
        list(replay_pcap(FIXTURE_DIR / "missing.pcap"))


def test_replay_pcap_packet_structure():
    packets = list(
        replay_pcap(FIXTURE_DIR / "benign.pcap")
    )

    required_fields = {
        "timestamp",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "protocol",
        "flags",
        "byte_count",
    }

    assert packets

    for packet in packets:
        assert set(packet.keys()) == required_fields
        assert packet["protocol"] in {"TCP", "UDP"}
        assert packet["byte_count"] > 0
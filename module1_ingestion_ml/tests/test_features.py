
import pytest

from module1_ingestion_ml.features import extract_window_features
from module1_ingestion_ml.sniffer import replay_pcap

FIXTURE_DIR = "module1_ingestion_ml/fixtures/pcap"


def test_invalid_window_size():
    with pytest.raises(ValueError):
        extract_window_features([], window_seconds=0)


def test_benign_feature_extraction():
    packets = list(
        replay_pcap(f"{FIXTURE_DIR}/benign.pcap")
    )

    features = extract_window_features(packets)

    assert features
    assert sum(f["pkt_count"] for f in features) == 240

    for frame in features:
        assert frame["pkt_count"] > 0
        assert frame["byte_count"] > 0
        assert 0 <= frame["syn_ratio"] <= 1


def test_syn_flood_feature_extraction():
    packets = list(
        replay_pcap(f"{FIXTURE_DIR}/syn_flood.pcap")
    )

    features = extract_window_features(packets)

    assert sum(f["pkt_count"] for f in features) == 500

    assert any(
        f["syn_ratio"] == 1.0
        and f["pkt_count"] == 500
        for f in features
    )


def test_port_scan_feature_extraction():
    packets = list(
        replay_pcap(f"{FIXTURE_DIR}/port_scan.pcap")
    )

    features = extract_window_features(packets)

    assert sum(f["pkt_count"] for f in features) == 120

    assert any(
        f["unique_dst_ports"] == 120
        and f["pkt_count"] == 120
        for f in features
    )


def test_udp_syn_ratio_is_zero():
    packets = list(
        replay_pcap(f"{FIXTURE_DIR}/benign.pcap")
    )

    features = extract_window_features(packets)

    udp_frames = [
        f for f in features
        if f["protocol"] == "UDP"
    ]

    assert udp_frames

    assert all(
        f["syn_ratio"] == 0.0
        for f in udp_frames
    )


def test_windows_are_separated():
    packets = [
        {
            "timestamp": 1.0,
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "src_port": 4000,
            "dst_port": 80,
            "protocol": "TCP",
            "flags": "S",
            "byte_count": 60,
        },
        {
            "timestamp": 3.0,
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "src_port": 4000,
            "dst_port": 80,
            "protocol": "TCP",
            "flags": "S",
            "byte_count": 60,
        },
    ]

    features = extract_window_features(packets, 2.0)

    assert len(features) == 2
    assert features[0]["pkt_count"] == 1
    assert features[1]["pkt_count"] == 1

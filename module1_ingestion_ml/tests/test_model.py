import pytest

from module1_ingestion_ml.model import score_features


def make_features(**overrides):
    features = {
        "timestamp": 1.0,
        "src_ip": "192.168.1.10",
        "dst_ip": "192.168.1.20",
        "src_port": 5000,
        "dst_port": 80,
        "protocol": "TCP",
        "flags": "S",
        "pkt_count": 10,
        "byte_count": 640,
        "syn_ratio": 0.2,
        "unique_dst_ports": 1,
    }
    features.update(overrides)
    return features


def test_normal_traffic():
    result = score_features(make_features())

    assert result.anomaly_score == 0.0
    assert result.severity == "normal"


def test_high_syn_ratio():
    result = score_features(make_features(
        pkt_count=150,
        syn_ratio=0.95,
    ))

    assert result.anomaly_score == 0.85
    assert result.severity == "critical"


def test_many_destination_ports():
    result = score_features(make_features(
        unique_dst_ports=30,
        syn_ratio=0.9,
    ))

    assert result.anomaly_score == 0.9
    assert result.severity == "critical"


def test_score_within_bounds():
    result = score_features(make_features())

    assert 0.0 <= result.anomaly_score <= 1.0


def test_deterministic_scoring():
    features = make_features()

    assert score_features(features) == score_features(features)


def test_invalid_syn_ratio():
    with pytest.raises(ValueError):
        score_features(make_features(syn_ratio=1.5))


def test_invalid_packet_count():
    with pytest.raises(ValueError):
        score_features(make_features(pkt_count=-1))


def test_missing_required_feature():
    features = make_features()
    del features["pkt_count"]

    with pytest.raises(KeyError):
        score_features(features)

def test_many_destination_ports_without_high_syn_ratio():
    result = score_features(make_features(
        unique_dst_ports=30,
        syn_ratio=0.2,
    ))

    assert result.anomaly_score == 0.0
    assert result.severity == "normal"
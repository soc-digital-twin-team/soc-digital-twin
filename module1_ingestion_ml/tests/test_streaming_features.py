import pytest

from module1_ingestion_ml.features import (
    extract_window_features,
    stream_window_features,
)
from module1_ingestion_ml.sniffer import replay_pcap


FIXTURE_DIR = "module1_ingestion_ml/fixtures/pcap"


@pytest.mark.parametrize(
    "fixture_name",
    [
        "benign.pcap",
        "port_scan.pcap",
        "syn_flood.pcap",
    ],
)
def test_streaming_matches_original(fixture_name):
    packets = list(
        replay_pcap(
            f"{FIXTURE_DIR}/{fixture_name}"
        )
    )

    expected = extract_window_features(packets)

    actual = list(
        stream_window_features(iter(packets))
    )

    assert actual == expected


def test_streaming_empty_input():
    assert list(stream_window_features([])) == []


def test_streaming_rejects_invalid_window():
    with pytest.raises(ValueError):
        list(
            stream_window_features(
                [],
                window_seconds=0,
            )
        )


def test_streaming_rejects_unordered_packets():
    packets = [
        {
            "timestamp": timestamp,
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "src_port": 4000,
            "dst_port": 80,
            "protocol": "TCP",
            "flags": "S",
            "byte_count": 60,
        }
        for timestamp in [3.0, 1.0]
    ]

    with pytest.raises(
        ValueError,
        match="earlier event-time window",
    ):
        list(stream_window_features(packets))

def test_streaming_emits_before_input_is_exhausted():
    consumed = []

    def packets():
        for timestamp in [1.0, 3.0, 5.0]:
            consumed.append(timestamp)

            yield {
                "timestamp": timestamp,
                "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.2",
                "src_port": 4000,
                "dst_port": 80,
                "protocol": "TCP",
                "flags": "S",
                "byte_count": 60,
            }

    features = stream_window_features(packets())

    first_window = next(features)

    assert first_window["pkt_count"] == 1
    assert consumed == [1.0, 3.0]

    remaining = list(features)

    assert len(remaining) == 2

def test_streaming_matches_batch_with_tiny_timestamp_regression():
    packets = [
        {
            "timestamp": 1.000001,
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "src_port": 4000,
            "dst_port": 80,
            "protocol": "TCP",
            "flags": "S",
            "byte_count": 60,
        },
        {
            "timestamp": 1.000000,
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "src_port": 4000,
            "dst_port": 443,
            "protocol": "TCP",
            "flags": "A",
            "byte_count": 70,
        },
        {
            "timestamp": 1.5,
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "src_port": 4000,
            "dst_port": 80,
            "protocol": "TCP",
            "flags": "S",
            "byte_count": 60,
        },
    ]

    expected = extract_window_features(packets)

    actual = list(
        stream_window_features(packets)
    )

    assert actual == expected
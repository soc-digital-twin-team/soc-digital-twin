import json
import pytest
from module1_ingestion_ml.sniffer import replay_pcap
from pathlib import Path

from module1_ingestion_ml.pipeline import process_pcap

from module1_ingestion_ml.pipeline import process_packets
from module1_ingestion_ml.schemas import TelemetryFrame

@pytest.mark.parametrize(
    "fixture_name",
    [
        "benign.pcap",
        "syn_flood.pcap",
        "port_scan.pcap",
    ],
)
def test_pcap_pipeline_preserves_packet_counts(
    tmp_path,
    fixture_name,
):
    pcap = (
        Path(__file__).parent.parent
        / "fixtures"
        / "pcap"
        / fixture_name
    )

    expected_packets = len(list(replay_pcap(pcap)))
    output = tmp_path / "telemetry.jsonl"

    count = process_pcap(pcap, output)

    frames = [
        TelemetryFrame.model_validate_json(line)
        for line in output.read_text().splitlines()
    ]

    assert len(frames) == count
    assert sum(frame.pkt_count for frame in frames) == expected_packets


def test_empty_pipeline(tmp_path):
    output = tmp_path / "telemetry.jsonl"

    count = process_packets([], output)

    assert count == 0
    assert not output.exists()

def test_pcap_end_to_end(tmp_path):
    pcap = (
        Path(__file__).parent.parent
        / "fixtures"
        / "pcap"
        / "benign.pcap"
    )

    output = tmp_path / "telemetry.jsonl"

    count = process_pcap(pcap, output)

    assert count > 0
    assert output.exists()

    records = output.read_text().splitlines()

    assert len(records) == count

    for record in records:
        frame = TelemetryFrame.model_validate_json(
            record
        )
        assert frame.pkt_count > 0

def test_end_to_end_pipeline(tmp_path):
    packets = [
        {
            "timestamp": 1.0,
            "src_ip": "192.168.1.10",
            "dst_ip": "192.168.1.20",
            "src_port": 5000,
            "dst_port": 80,
            "protocol": "TCP",
            "flags": "S",
            "byte_count": 64,
        },
        {
            "timestamp": 1.5,
            "src_ip": "192.168.1.10",
            "dst_ip": "192.168.1.20",
            "src_port": 5000,
            "dst_port": 80,
            "protocol": "TCP",
            "flags": "A",
            "byte_count": 64,
        },
    ]

    output = tmp_path / "telemetry.jsonl"

    count = process_packets(packets, output)

    assert count == 1
    assert output.exists()

    records = output.read_text().splitlines()

    assert len(records) == 1

    data = json.loads(records[0])
    frame = TelemetryFrame.model_validate(data)

    assert frame.pkt_count == 2
    assert frame.byte_count == 128
    assert frame.syn_ratio == 0.5
    assert frame.severity == "normal"
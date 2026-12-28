import json
from pathlib import Path

from module1_ingestion_ml.pipeline import process_pcap

from module1_ingestion_ml.pipeline import process_packets
from module1_ingestion_ml.schemas import TelemetryFrame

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
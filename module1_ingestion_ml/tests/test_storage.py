import pytest

from module1_ingestion_ml.publisher import TelemetryPublisher
from module1_ingestion_ml.schemas import TelemetryFrame
from module1_ingestion_ml.storage import read_telemetry


def make_frame():
    return TelemetryFrame(
        timestamp=1.0,
        src_ip="192.168.1.10",
        dst_ip="192.168.1.20",
        src_port=5000,
        dst_port=80,
        protocol="TCP",
        flags="S",
        pkt_count=10,
        byte_count=640,
        syn_ratio=0.2,
        unique_dst_ports=1,
        anomaly_score=0.0,
        severity="normal",
    )


def test_reader_roundtrip(tmp_path):
    path = tmp_path / "telemetry.jsonl"
    frame = make_frame()

    TelemetryPublisher(path).publish(frame)

    assert list(read_telemetry(path)) == [frame]


def test_reader_empty_file(tmp_path):
    path = tmp_path / "empty.jsonl"
    path.touch()

    assert list(read_telemetry(path)) == []


def test_reader_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        list(read_telemetry(tmp_path / "missing.jsonl"))


def test_reader_invalid_record(tmp_path):
    path = tmp_path / "invalid.jsonl"
    path.write_text('{"invalid": true}\n')

    with pytest.raises(ValueError):
        list(read_telemetry(path))
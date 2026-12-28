import json

import pytest

from module1_ingestion_ml.publisher import TelemetryPublisher
from module1_ingestion_ml.schemas import TelemetryFrame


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


def test_publish_creates_file(tmp_path):
    output = tmp_path / "telemetry.jsonl"
    publisher = TelemetryPublisher(output)

    publisher.publish(make_frame())

    assert output.exists()


def test_published_json_is_valid(tmp_path):
    output = tmp_path / "telemetry.jsonl"
    publisher = TelemetryPublisher(output)
    frame = make_frame()

    publisher.publish(frame)

    data = json.loads(output.read_text())

    assert data == frame.model_dump()


def test_multiple_frames_are_appended(tmp_path):
    output = tmp_path / "telemetry.jsonl"
    publisher = TelemetryPublisher(output)

    publisher.publish(make_frame())
    publisher.publish(make_frame())

    assert len(output.read_text().splitlines()) == 2


def test_invalid_frame_rejected(tmp_path):
    publisher = TelemetryPublisher(
        tmp_path / "telemetry.jsonl"
    )

    with pytest.raises(TypeError):
        publisher.publish({"invalid": "data"})


def test_nested_directory_created(tmp_path):
    output = tmp_path / "nested" / "telemetry.jsonl"
    publisher = TelemetryPublisher(output)

    publisher.publish(make_frame())

    assert output.exists()
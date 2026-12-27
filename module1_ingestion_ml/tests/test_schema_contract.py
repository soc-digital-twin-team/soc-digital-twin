import json
import pytest
from pydantic import ValidationError

from module1_ingestion_ml.schemas import TelemetryFrame

CRITICAL_THRESHOLD = 0.8


def classify_severity(anomaly_score: float, warning_threshold: float = 0.5) -> str:
    if anomaly_score > CRITICAL_THRESHOLD:
        return "critical"
    if anomaly_score >= warning_threshold:
        return "warning"
    return "normal"


def route_event(frame: TelemetryFrame) -> str:
    return (
        "module3_triage_queue"
        if frame.anomaly_score > CRITICAL_THRESHOLD
        else "module2_viewport_coalesce"
    )


def _sample_payload(**overrides) -> dict:
    base = {
        "timestamp": 1798315920.0,
        "src_ip": "192.168.0.109",
        "dst_ip": "192.168.0.1",
        "src_port": 51422,
        "dst_port": 443,
        "protocol": "TCP",
        "flags": "SYN,ACK",
        "pkt_count": 24,
        "byte_count": 3120,
        "syn_ratio": 0.12,
        "unique_dst_ports": 2,
        "anomaly_score": 0.15,
        "severity": "normal",
    }
    base.update(overrides)
    return base


def test_required_schema_keys_frozen():
    expected_keys = {
        "timestamp",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "protocol",
        "flags",
        "pkt_count",
        "byte_count",
        "syn_ratio",
        "unique_dst_ports",
        "anomaly_score",
        "severity",
    }
    schema_props = set(TelemetryFrame.model_json_schema()["properties"].keys())
    assert schema_props == expected_keys


def test_valid_normal_frame_and_json_roundtrip():
    frame = TelemetryFrame(**_sample_payload(anomaly_score=0.15, severity="normal"))
    assert route_event(frame) == "module2_viewport_coalesce"
    restored = TelemetryFrame.model_validate(json.loads(frame.model_dump_json()))
    assert restored == frame


@pytest.mark.parametrize(
    ("score", "severity", "expected_route"),
    [
        (0.0, "normal", "module2_viewport_coalesce"),
        (0.65, "warning", "module2_viewport_coalesce"),
        (0.8, "warning", "module2_viewport_coalesce"),
        (0.8001, "critical", "module3_triage_queue"),
        (1.0, "critical", "module3_triage_queue"),
    ],
)
def test_anomaly_score_threshold_and_routing(score, severity, expected_route):
    frame = TelemetryFrame(**_sample_payload(anomaly_score=score, severity=severity))
    assert classify_severity(frame.anomaly_score) == severity
    assert route_event(frame) == expected_route


@pytest.mark.parametrize(
    "bad_override",
    [
        {"anomaly_score": -0.01},
        {"anomaly_score": 1.01},
        {"syn_ratio": -0.1},
        {"syn_ratio": 1.1},
        {"src_port": -1},
        {"dst_port": 70000},
        {"pkt_count": -5},
        {"byte_count": -1},
        {"unique_dst_ports": -1},
        {"severity": "severe"},
    ],
)
def test_invalid_bounds_and_enums_rejected(bad_override):
    with pytest.raises(ValidationError):
        TelemetryFrame(**_sample_payload(**bad_override))
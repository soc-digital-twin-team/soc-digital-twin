from .schemas import TelemetryFrame


def score_features(features: dict) -> TelemetryFrame:
    """
    Score a traffic feature window and return
    a validated telemetry frame.
    """

    packet_count = features["pkt_count"]
    syn_ratio = features["syn_ratio"]
    unique_ports = features["unique_dst_ports"]

    score = 0.0

    if packet_count >= 100 and syn_ratio >= 0.8:
        score = max(score, 0.85)

    if (
        features["protocol"] == "TCP"
        and unique_ports >= 20
        and syn_ratio >= 0.8
        and "A" not in features["flags"].split(",")
    ):
        score = max(score, 0.9)

    if score > 0.8:
        severity = "critical"
    elif score >= 0.65:
        severity = "warning"
    else:
        severity = "normal"

    return TelemetryFrame(
        **features,
        anomaly_score=score,
        severity=severity,
    )
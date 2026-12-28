from .sniffer import replay_pcap
from collections.abc import Iterable
from pathlib import Path

from .features import extract_window_features
from .model import score_features
from .publisher import TelemetryPublisher


def process_packets(
    packets: Iterable[dict],
    output_path: str | Path,
    window_seconds: float = 2.0,
) -> int:
    """Process packet records and publish telemetry frames."""

    publisher = TelemetryPublisher(output_path)

    features = extract_window_features(
        packets,
        window_seconds=window_seconds,
    )

    for feature_window in features:
        frame = score_features(feature_window)
        publisher.publish(frame)

    return len(features)

def process_pcap(
    pcap_path: str | Path,
    output_path: str | Path,
    window_seconds: float = 2.0,
) -> int:
    """Replay a PCAP file and publish telemetry frames."""

    return process_packets(
        replay_pcap(pcap_path),
        output_path,
        window_seconds=window_seconds,
    )
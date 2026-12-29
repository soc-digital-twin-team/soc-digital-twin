from collections.abc import Iterable
from pathlib import Path

from .features import stream_window_features
from .model import score_features
from .publisher import TelemetryPublisher
from .sniffer import replay_pcap


def process_packets(
    packets: Iterable[dict],
    output_path: str | Path,
    window_seconds: float = 2.0,
) -> int:
    """Process packet records and publish telemetry frames."""

    publisher = TelemetryPublisher(output_path)

    features = stream_window_features(
        packets,
        window_seconds=window_seconds,
    )

    frame_count = 0

    for feature_window in features:
        frame = score_features(feature_window)
        publisher.publish(frame)
        frame_count += 1

    return frame_count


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

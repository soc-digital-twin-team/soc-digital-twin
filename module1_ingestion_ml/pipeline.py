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
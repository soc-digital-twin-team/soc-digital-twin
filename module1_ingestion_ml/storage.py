from collections.abc import Iterator
from pathlib import Path

from .schemas import TelemetryFrame


def read_telemetry(path: str | Path) -> Iterator[TelemetryFrame]:
    """Read and validate telemetry frames from a JSONL file."""

    with Path(path).open(encoding="utf-8") as source:
        for line in source:
            if line.strip():
                yield TelemetryFrame.model_validate_json(line)
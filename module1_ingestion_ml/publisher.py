from pathlib import Path

from .schemas import TelemetryFrame


class TelemetryPublisher:
    """Publish validated telemetry frames to a JSONL file."""

    def __init__(self, output_path: str | Path):
        self.output_path = Path(output_path)

    def publish(self, frame: TelemetryFrame) -> None:
        if not isinstance(frame, TelemetryFrame):
            raise TypeError(
                "frame must be a TelemetryFrame"
            )

        self.output_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        with self.output_path.open(
            "a", encoding="utf-8"
        ) as output:
            output.write(frame.model_dump_json())
            output.write("\n")
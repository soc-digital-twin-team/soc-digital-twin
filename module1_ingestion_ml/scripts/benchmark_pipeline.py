import argparse
import json
import sys
import time
import tracemalloc
from pathlib import Path

from module1_ingestion_ml.pipeline import process_packets
from module1_ingestion_ml.sniffer import replay_pcap

def get_peak_rss_mb():
    """Return process peak RSS in MB (Linux/macOS)."""

    import resource

    peak_rss = resource.getrusage(
        resource.RUSAGE_SELF
    ).ru_maxrss

    if sys.platform == "darwin":
        return peak_rss / (1024 ** 2)

    return peak_rss / 1024

def benchmark(pcap_path, output_path, window_seconds):
    packet_count = 0

    def counted_packets():
        nonlocal packet_count

        for packet in replay_pcap(pcap_path):
            packet_count += 1
            yield packet

    output_path = Path(output_path)

    if output_path.exists():
        raise FileExistsError(
            f"Output already exists: {output_path}. "
            "Choose a new output path."
        )

    tracemalloc.start()
    start = time.perf_counter()

    try:
        frame_count = process_packets(
            counted_packets(),
            output_path,
            window_seconds=window_seconds,
        )

        elapsed = time.perf_counter() - start
        _, peak_memory = tracemalloc.get_traced_memory()
        peak_rss_mb = get_peak_rss_mb()

    finally:
        tracemalloc.stop()

    return {
        "pcap": str(pcap_path),
        "pcap_size_mb": round(
            Path(pcap_path).stat().st_size / (1024 ** 2), 3
        ),
        "supported_packets": packet_count,
        "telemetry_frames": frame_count,
        "duration_seconds": round(elapsed, 4),
        "packets_per_second": round(
            packet_count / elapsed, 2
        ) if elapsed else 0,
        "peak_traced_memory_mb": round(
            peak_memory / (1024 ** 2), 3
        ),
        "process_peak_rss_mb": round(
            peak_rss_mb, 3
        ),
    }


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("pcap")
    parser.add_argument(
        "--output",
        default="output/benchmark.jsonl",
    )
    parser.add_argument(
        "--window-seconds",
        type=float,
        default=2.0,
    )

    args = parser.parse_args()

    result = benchmark(
        args.pcap,
        args.output,
        args.window_seconds,
    )

    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
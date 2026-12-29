import hashlib
import argparse
import json
import resource
import subprocess
import sys
import time
import tracemalloc
from pathlib import Path

# Add project root to Python import path.
PROJECT_ROOT = Path(__file__).resolve().parents[2]

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from module1_ingestion_ml.features import (
    extract_window_features,
    stream_window_features,
)
from module1_ingestion_ml.sniffer import replay_pcap


def get_peak_rss_mb():
    """Return process peak RSS in MB on Linux/macOS."""

    peak_rss = resource.getrusage(
        resource.RUSAGE_SELF
    ).ru_maxrss

    if sys.platform == "darwin":
        return peak_rss / (1024 ** 2)

    return peak_rss / 1024



def run_worker(mode, pcap_path, window_seconds):
    """Run one feature extraction mode and measure resources."""

    packet_count = 0
    feature_count = 0
    feature_hash = hashlib.sha256()

    def counted_packets():
        nonlocal packet_count

        for packet in replay_pcap(pcap_path):
            packet_count += 1
            yield packet

    def update_hash(feature):
        encoded = json.dumps(
            feature,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")

        feature_hash.update(encoded)
        feature_hash.update(b"\n")

    tracemalloc.start()
    start = time.perf_counter()

    try:
        if mode == "batch":
            features = extract_window_features(
                counted_packets(),
                window_seconds=window_seconds,
            )

            feature_count = len(features)

            for feature in features:
                update_hash(feature)

        else:
            for feature in stream_window_features(
                counted_packets(),
                window_seconds=window_seconds,
            ):
                update_hash(feature)
                feature_count += 1

        elapsed = time.perf_counter() - start

        _, peak_memory = tracemalloc.get_traced_memory()
        peak_rss_mb = get_peak_rss_mb()

    finally:
        tracemalloc.stop()

    return {
        "mode": mode,
        "pcap": str(pcap_path),
        "parsed_packets": packet_count,
        "feature_windows": feature_count,
        "feature_sha256": feature_hash.hexdigest(),
        "duration_seconds": round(elapsed, 6),
        "packets_per_second": round(
            packet_count / elapsed, 2
        ) if elapsed else 0,
        "python_peak_memory_mb": round(
            peak_memory / (1024 ** 2), 4
        ),
        "process_peak_rss_mb": round(
            peak_rss_mb, 3
        ),
    }



def run_subprocess(mode, pcap_path, window_seconds):
    """Execute one benchmark mode in a separate process."""

    command = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--worker",
        mode,
        str(pcap_path),
        "--window-seconds",
        str(window_seconds),
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=True,
    )

    return json.loads(result.stdout)


def benchmark(pcap_path, window_seconds):
    """Compare batch and streaming feature extraction."""

    batch = run_subprocess(
        "batch",
        pcap_path,
        window_seconds,
    )

    streaming = run_subprocess(
        "streaming",
        pcap_path,
        window_seconds,
    )

    equivalent = (
        batch["feature_sha256"]
        == streaming["feature_sha256"]
    )

    batch.pop("feature_sha256")
    streaming.pop("feature_sha256")

    results = {
        "pcap": str(pcap_path),
        "pcap_size_mb": round(
            Path(pcap_path).stat().st_size / (1024 ** 2),
            4,
        ),
        "feature_equivalence": equivalent,
        "batch": batch,
        "streaming": streaming,
    }

    if batch["parsed_packets"] != streaming["parsed_packets"]:
        raise RuntimeError("Parsed packet counts do not match")

    if batch["feature_windows"] != streaming["feature_windows"]:
        raise RuntimeError("Feature window counts do not match")

    if not equivalent:
        raise RuntimeError("Batch and streaming features differ")

    return results


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("pcap", nargs="?")
    parser.add_argument(
        "--window-seconds",
        type=float,
        default=2.0,
    )
    parser.add_argument(
        "--worker",
        choices=["batch", "streaming"],
    )

    args = parser.parse_args()

    if args.worker:
        if not args.pcap:
            parser.error("Worker mode requires a PCAP path")

        result = run_worker(
            args.worker,
            args.pcap,
            args.window_seconds,
        )

        print(json.dumps(result))
        return

    if not args.pcap:
        parser.error("A PCAP path is required")

    results = benchmark(
        args.pcap,
        args.window_seconds,
    )

    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()

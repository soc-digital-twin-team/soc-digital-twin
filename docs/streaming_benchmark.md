# Streaming Pipeline Benchmark

## Environment

- Operating system: Linux
- Dataset: CIC-IDS2017
- PCAP: monday_sample_10k.pcap
- PCAP size: 1.95 MB
- Telemetry window: 2 seconds

## Results

| Metric | Value |
|---|---:|
| Supported packets | 8,177 |
| Telemetry frames | 862 |
| Processing time | 29.6603 seconds |
| Throughput | 275.69 packets/sec |
| Peak traced Python memory | 1.441 MB |
| Process peak RSS | 83.531 MB |
| Output verification | 862 JSONL lines |

## Reproduction

```bash
python -m module1_ingestion_ml.scripts.benchmark_pipeline \
  datasets/monday_sample_10k.pcap \
  --output output/benchmark_streaming_10k.jsonl \
  --window-seconds 2.0
```

## Notes

These results establish an initial streaming baseline.
A comparable batch benchmark is required before claiming
performance improvements. Results are from a single run.

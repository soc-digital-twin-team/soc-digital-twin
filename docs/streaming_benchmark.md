# Batch vs Streaming Pipeline Benchmark

## Environment

- Operating system: Linux
- Dataset: CIC-IDS2017
- PCAP: monday_sample_10k.pcap
- PCAP size: 1.95 MB
- Telemetry window: 2 seconds
- Trials: 3 per implementation

## Average Results

| Metric | Batch | Streaming | Difference |
|---|---:|---:|---:|
| Supported packets | 8,177 | 8,177 | — |
| Telemetry frames | 862 | 862 | — |
| Execution time | 28.8968 s | 31.1652 s | 7.85% slower |
| Throughput | 285.49 pkt/s | 262.85 pkt/s | 7.93% lower |
| Peak Python memory | 5.288 MB | 1.441 MB | 72.75% lower |
| Process peak RSS | 95.403 MB | 83.567 MB | 12.41% lower |

## Individual Trials

| Trial | Batch time | Streaming time | Batch memory | Streaming memory |
|---|---:|---:|---:|---:|
| 1 | 31.5540 s | 29.6603 s | 5.287 MB | 1.441 MB |
| 2 | 29.8590 s | 30.9403 s | 5.288 MB | 1.441 MB |
| 3 | 25.2773 s | 32.8950 s | 5.288 MB | 1.441 MB |

## Correctness Validation

All six valid benchmark outputs contained 862 frames.
Frame contents were identical after ignoring ordering.

## Conclusion

Streaming reduced Python memory usage and process RSS.
However, it was slower on average in this experiment.

The results are limited to one small PCAP and three trials
per implementation. Larger datasets and alternating trial
order are recommended for further performance evaluation.

## Reproduction

Run from the project root with the virtual environment activated:

```bash
python -m module1_ingestion_ml.scripts.benchmark_pipeline \
  datasets/monday_sample_10k.pcap \
  --output output/benchmark_streaming_10k.jsonl \
  --window-seconds 2.0
```

Use a new output filename for each trial.

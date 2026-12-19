# Synthetic benchmark

Run the evaluation on the dashboard or with
`.venv/bin/python -m sentinel_ids.evaluation`. The CLI writes JSON. The
dashboard persists the latest completed report and offers CSV and JSON export.

Dataset version 1 generates 72 traces per split, with 36 normal and 36
suspicious traces. Seeds 1701 and 9349 produce the tuning and held-out
evaluation datasets respectively. Labels reflect the intended workload class.
Normal traces cover routine traffic, bursts, and multi-service use.
Suspicious traces model port scans, connection-rate anomalies, and both.
Borderline sizes overlap so both false positives and false negatives are possible.
Only synthetic event objects are created.

Each trace begins with a fresh engine. Any network detection makes its predicted
label suspicious. The evaluation compares port/rate thresholds 8/35, 10/50,
and 14/65 with the existing ten-second windows. The tuning recommendation uses
highest tuning F1, then lowest tuning false-positive rate, then the default as a
tie-breaker where applicable. Held-out results are reported for all three.
The benchmark leaves the operational settings and event history untouched.

Confusion counts and derived metrics are trace-level. Detection latency is
event-time from the first record to first detection on true-positive traces.
Throughput and CPU time measure replay through the Python engine, excluding
dataset generation and HTTP/SQLite overhead. CPU percent is relative to one
core over replay wall time. Peak Python allocation is measured in a second
pass. Peak RSS is the benchmark subprocess high-water mark for the entire run.
Classification results are deterministic for the dataset version and seeds.
Performance measurements vary by run and machine. The synthetic scores do
not establish performance on a live VirtualBox network or a public benchmark.

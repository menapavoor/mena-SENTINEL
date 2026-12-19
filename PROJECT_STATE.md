# Verification record

## Repeat the checks

From the repository root after [installation](docs/INSTALLATION.md), run each command separately.

```bash
.venv/bin/python -m unittest discover -s tests -v
npm --prefix frontend run typecheck
npm --prefix frontend run build
.venv/bin/python -m sentinel_ids.evaluation
```

The first command discovers test cases and prints individual outcomes. The second checks TypeScript without emitting files. The third checks types and builds the dashboard in frontend/dist. The last prints a new synthetic benchmark as JSON. To persist a report for download use the dashboard’s Academic evaluation panel.

![Kali terminal result for the automated test suite](docs/screenshots/tests.png)

The supplied Kali WSL run passed 28 tests in 1.810 seconds. Tests cover window boundaries, duplicate handling, rollback, scoring, API contracts, packet classification, lifecycle and evaluation logic. A passing suite does not establish that a live interface was accessible.

## Detection demonstration

| Scenario | Submitted | Processed | Late | Duplicates | Observed |
| --- | ---: | ---: | ---: | ---: | --- |
| Normal traffic | 8 | 8 | 0 | 0 | No detections |
| Combined detections | 55 | 55 | 0 | 0 | Port scan and connection rate, maximum 80 |

The dashboard already held 16 events before the combined run. It then showed 71 events and two critical incidents. The isolated port-scan and rate scenarios are also implemented. Their separate execution results were not supplied.

## Held-out evaluation

Dataset v1 uses 72 labelled synthetic traces per split. Tuning uses seed 1701. Held-out evaluation uses 9349. Each trace starts with a fresh engine. One or more detections classify the trace as suspicious.

![Default configuration on held-out traces](docs/screenshots/benchmark.png)

| Actual class | Predicted suspicious | Predicted normal |
| --- | ---: | ---: |
| Suspicious | 31 true positives | 5 false negatives |
| Normal | 2 false positives | 34 true negatives |

| Metric | Calculation | Result |
| --- | --- | ---: |
| Precision | 31 / 33 | 93.9% |
| Recall | 31 / 36 | 86.1% |
| F1 | 62 / 69 | 89.9% |
| Accuracy | 65 / 72 | 90.3% |
| False-positive rate | 2 / 36 | 5.6% |

| Profile | Distinct ports | Attempts | Held-out F1 | False-positive rate |
| --- | ---: | ---: | ---: | ---: |
| Sensitive | 8 | 35 | 84.3% | 33.3% |
| Default | 10 | 50 | 89.9% | 5.6% |
| Conservative | 14 | 65 | 66.7% | 0.0% |

Sensitive won on the tuning split. Default had the highest displayed held-out F1. Selecting a profile after looking at held-out scores would require a fresh independent test to estimate generalization.

![Performance tradeoffs across three profiles](docs/screenshots/thresholds.png)

The dashboard run at 20:53:02 UTC on 19 December 2026 replayed 2,315 events at 175,908 events/s. CPU time was 0.0132 s at 100% of one core. Peak Python allocations were 0.03 MiB and peak process RSS was 57.25 MiB. Mean event-time delay to first detection was 1,371.6 ms over 31 true positives. This delay follows synthetic timestamps. Throughput measures engine replay only and varies by machine. See [measurement method](docs/EVALUATION.md).

The [independent replay](docs/examples/replay.json) was generated from this source during documentation verification. It reproduced the default confusion counts. Its machine-dependent timings differ from the screenshot. The accompanying [CSV](docs/examples/metrics.csv) summarizes classification metrics for both splits.

## Boundaries of this demonstration

The [WSL screen](docs/screenshots/monitoring.png) reports denied raw packet access and an unavailable SSH journal. The visible events are synthetic. Earlier development notes describe a separate isolated virtual Ethernet check. That check does not validate WSL or a VirtualBox interface. See [authorized helper setup](docs/CAPTURE.md). The mock recommendation handoff was checked with synthetic data and returned `applied: false`. No nftables service is included.

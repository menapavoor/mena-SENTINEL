"""Reproducible, synthetic-only IDS evaluation and process measurements."""

import csv
from dataclasses import dataclass
from datetime import timedelta
from io import StringIO
import json
import random
from resource import RUSAGE_SELF, getrusage
from statistics import mean
from time import perf_counter, process_time
import tracemalloc

from .engine import Engine, Rule
from .events import NetworkEvent
from .simulation import DEFAULT_START


CONFIGURATIONS = {"sensitive": (8, 35), "default": (10, 50), "conservative": (14, 65)}
SEEDS = {"tuning": 1701, "evaluation": 9349}


@dataclass(frozen=True)
class Trace:
    label: str
    suspicious: bool
    events: tuple[NetworkEvent, ...]


def dataset(seed: int) -> tuple[Trace, ...]:
    randomizer = random.Random(seed)
    traces = []
    for index in range(72):
        label = ("normal_web", "normal_burst", "normal_services",
                 "port_scan", "connection_rate", "combined")[index % 6]
        suspicious = index % 6 >= 3
        if label == "normal_web":
            count, distinct = randomizer.randint(8, 20), 2
        elif label == "normal_burst":
            count, distinct = randomizer.randint(25, 48), 2
        elif label == "normal_services":
            count, distinct = randomizer.randint(10, 22), randomizer.randint(5, 10)
        elif label == "port_scan":
            count = distinct = randomizer.randint(7, 17)
        elif label == "connection_rate":
            count, distinct = randomizer.randint(32, 76), 2
        else:
            count, distinct = randomizer.randint(38, 76), randomizer.randint(8, 17)
        start = DEFAULT_START + timedelta(seconds=index * 60)
        gap_ms = randomizer.randint(40, 110)
        ports = randomizer.sample(range(8000, 9000), distinct)
        records = tuple(NetworkEvent(
            f"evaluation:{seed}:{index}:{offset}", start + timedelta(milliseconds=offset * gap_ms),
            f"192.0.2.{index + 1}", "198.51.100.10", source_port=40000 + offset,
            destination_port=ports[offset % distinct], tcp_flags="S",
            event_source="simulation:evaluation", capture_mode="simulation",
        ) for offset in range(count))
        traces.append(Trace(label, suspicious, records))
    randomizer.shuffle(traces)
    return tuple(traces)


def replay(traces: tuple[Trace, ...], thresholds: tuple[int, int]):
    window = timedelta(seconds=10)
    for trace in traces:
        engine = Engine(Rule(window, thresholds[0], 50), Rule(window, thresholds[1], 30))
        first_detection = None
        for event in trace.events:
            if engine.ingest(event) and first_detection is None:
                first_detection = (event.timestamp - trace.events[0].timestamp).total_seconds() * 1000
        yield trace.suspicious, first_detection


def ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def summarize(predictions) -> dict:
    tp = tn = fp = fn = 0
    latency = []
    for suspicious, detected_at in predictions:
        if suspicious and detected_at is not None:
            tp += 1
            latency.append(detected_at)
        elif suspicious:
            fn += 1
        elif detected_at is not None:
            fp += 1
        else:
            tn += 1
    return {
        "tp": tp, "tn": tn, "fp": fp, "fn": fn,
        "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
        "f1": ratio(2 * tp, 2 * tp + fp + fn),
        "accuracy": ratio(tp + tn, tp + tn + fp + fn),
        "false_positive_rate": ratio(fp, fp + tn),
        "latency_samples": len(latency),
        "mean_detection_latency_ms": mean(latency) if latency else None,
    }


def measure(traces: tuple[Trace, ...], thresholds: tuple[int, int]) -> dict:
    events = sum(len(trace.events) for trace in traces)
    wall, cpu = perf_counter(), process_time()
    metrics = summarize(replay(traces, thresholds))
    elapsed, cpu_seconds = perf_counter() - wall, process_time() - cpu

    # Profile allocations in a separate pass to keep tracing overhead out of throughput.
    tracemalloc.start()
    try:
        for _ in replay(traces, thresholds):
            pass
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return {
        **metrics, "events": events, "elapsed_seconds": elapsed,
        "throughput_events_per_second": events / elapsed,
        "cpu_seconds": cpu_seconds, "cpu_percent_one_core": 100 * cpu_seconds / elapsed,
        "peak_python_bytes": peak,
    }


def run_evaluation() -> dict:
    splits = {name: dataset(seed) for name, seed in SEEDS.items()}
    configurations = [{
        "name": name, "port_scan_threshold": thresholds[0], "connection_rate_threshold": thresholds[1],
        **{split: measure(traces, thresholds) for split, traces in splits.items()},
    } for name, thresholds in CONFIGURATIONS.items()]
    tuning_winner = max(configurations, key=lambda row: (
        row["tuning"]["f1"], -row["tuning"]["false_positive_rate"], row["name"] == "default",
    ))
    return {
        "dataset_version": 1, "seeds": SEEDS,
        "process_peak_rss_bytes": getrusage(RUSAGE_SELF).ru_maxrss * 1024,
        "traces_per_split": len(splits["evaluation"]),
        "tuning_selected": tuning_winner["name"],
        "configurations": configurations,
    }


def as_csv(report: dict) -> str:
    output = StringIO()
    rows = [{
        "dataset_version": report["dataset_version"], "seed": report["seeds"][split],
        "measured_at": report.get("measured_at", ""),
        "split": split, "configuration": item["name"],
        "process_peak_rss_bytes": report["process_peak_rss_bytes"],
        "port_scan_threshold": item["port_scan_threshold"],
        "connection_rate_threshold": item["connection_rate_threshold"], **item[split],
    } for item in report["configurations"] for split in SEEDS]
    writer = csv.DictWriter(output, fieldnames=list(rows[0]))
    writer.writeheader()
    writer.writerows(rows)
    return output.getvalue()


if __name__ == "__main__":
    print(json.dumps(run_evaluation(), allow_nan=False))

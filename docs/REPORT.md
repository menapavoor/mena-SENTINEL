# SENTINEL IDS · Academic report

## Abstract

SENTINEL monitors normalized network and optional SSH authentication metadata
for unusually broad port access, high connection rates, and repeated login
failures. It combines active observations into an explainable risk score, stores
evidence in SQLite, and provides a local dashboard for investigation and
reproducible evaluation. At default thresholds it achieved 89.86% F1 and a 5.56%
false-positive rate on the versioned held-out synthetic benchmark.

## Introduction and problem statement

Administrators need to identify suspicious activity among many routine records.
A single connection or failed login has limited context. Conversely, treating
every failure or burst as an incident creates alert fatigue. The problem is to
aggregate recent observations and show what triggered an alert while preserving
privacy and a human policy decision for any response.

## Objectives

1. Accept validated, timestamped records from capture, integration and simulation.
2. Detect suspicious patterns with inspectable, configurable rules.
3. Preserve alert evidence, status, risk changes and evaluation results.
4. Integrate with team monitoring and firewall components through explicit
   contracts, with isolated standalone demonstrations.
5. Measure detection quality and processing cost on separate synthetic datasets.

## Existing and proposed systems

Signature-based monitoring is effective for known patterns. Host log review
provides authentication context. Native tools can also display traffic and rates.
Operators often need a separate step to correlate those signals. SENTINEL uses
stateful rules and a local dashboard to combine three narrowly scoped signals.
Its contribution is transparent detection and evidence handling, with thresholds
that can be tuned and evaluated within the same project.

## Architecture

```mermaid
flowchart LR
  M["Member 1 producer"] --> API["Local FastAPI"]
  C["Dedicated raw socket helper"] --> S["Scapy metadata worker"]
  S --> API
  J["Authorized SSH journal"] --> API
  X["Synthetic scenarios"] --> API
  API --> E["Python rule engine"]
  API <--> D[("SQLite")]
  API <-->|"REST and WebSocket"| U["React dashboard"]
  API --> F["Member 3 policy review and inert mock"]
  B["Separate benchmark process"] --> API
```

The helper binds one authorized interface and drops capabilities before
streaming bounded frames. The worker forwards metadata only. The API and browser
services run under the ordinary account and bind to loopback. SQLite uses WAL
mode and a single application worker.

## Event data flow

```mermaid
flowchart TD
  A["Record or batch"] --> B["Validate schema; normalize UTC and IPs"]
  B --> C["Sort batch by timestamp and check stable event IDs"]
  C --> D{"Duplicate, late or eligible?"}
  D -->|"Exact duplicate"| E["Return duplicate disposition"]
  D -->|"Late"| F["Store record with late disposition"]
  D -->|"Eligible"| G["Expire windows and apply detector rules"]
  G --> H["Recompute risk and create or update alerts"]
  H --> I["Commit records, alert evidence and risk transitions"]
  I --> J["Publish update; dashboard refreshes from API"]
```

A conflicting ID returns HTTP 409 and rolls back the batch. The latest processed
timestamp is the watermark. A late record remains available for inspection and
does not alter an active window. Restart replay reconstructs the current
settings generation's window and cooldown state.

## Sliding windows and detection

At event time `t`, a window of length `W` retains timestamps in `(t − W, t]`.
A chronological deque supports eviction from the front. Each grouping key has its
own deque and occurrence counter. Removing one occurrence preserves the distinct
value until its last occurrence expires.

| Rule | Window key | Test and default contribution |
| --- | --- | --- |
| Port scan | Source and destination IP | At least 10 distinct destination ports in 10 s, +50 |
| Connection rate | Source IP | At least 50 eligible connection attempts in 10 s, +30 |
| SSH authentication | Source IP and collection mode | At least 5 journal failures in 60 s, +40 |

Captured TCP attempts use initial SYNs with ACK, FIN and RST clear. A short
four-tuple cache suppresses retransmissions. A normalized producer can supply
an independently classified UDP flow start. Passive UDP and ICMP records are
packet observations. SSH detections use authorized journal metadata or explicitly
labelled synthetic authentication records. The stored data omits payloads,
passwords, usernames and raw log messages.

```text
for each eligible event in event-time order:
    expire old entries, retransmission keys and score contributions
    if SSH failure and authentication is enabled:
        increment failures for (source, collection mode)
        emit evidence if failure threshold is met
    else if eligible connection attempt and not a TCP retransmission:
        append destination port to (source, destination) window
        append destination host to source rate window
        emit evidence for each threshold met
    refresh the expiry of each emitted rule contribution
    score = min(100, sum(active rule weights for source))
    insert or update alerts by detector, source, destination and collection mode
```

Appending or expiring deque entries costs amortized O(1) per insertion or
removal. Sorting an evidence list of `k` distinct values costs O(k log k).
Each contribution expiry uses O(log h) heap work for `h` scheduled expiries.
A submitted batch of `b` events uses O(b log b) ordering work in the general
case. Active detection windows require O(w + h) space for `w` unexpired
observations and expiry entries. Replay and retained alert/risk histories add
storage that grows with the dataset.

Each rule contributes once per source while active. A matching observation
refreshes its expiry to the detection time plus the rule window. Default severity
begins at 30 (Medium), 60 (High), and 80 (Critical). The combined simulated
rules therefore yield 80. Cooldown groups repeated detections and updates
evidence without changing a prior incident's manually assigned status.

## Database schema

| Table | Primary data and indexing |
| --- | --- |
| `events` | Sequence PK, unique event ID, UTC timestamp, disposition, settings generation, normalized JSON. Replay index on generation/disposition/sequence. |
| `alerts` | Alert ID PK, detection timestamp, triage status, risk/evidence/provenance JSON. Timestamp index. |
| `risk_scores` | Sequence PK, source IP, timestamp, contribution JSON. Source/sequence index. |
| `settings` | Singleton ID, generation counter and rule configuration JSON. |
| `evaluation_report` | Singleton ID and latest measured report JSON. |

## API and team integration

Member 1 delivers normalized metadata to `POST /api/events` or
`POST /api/events/batch`. Member 3 reads evidence and the recommended duration
from `GET /api/alerts/{alert_id}/recommendation`, then validates the local
policy before any operational action. A mock receiver confirms receipt without
applying rules. The [integration guide](INTEGRATION.md) specifies fields, examples
and response semantics. Swagger documents the API. The dashboard receives
WebSocket update notifications and refreshes data through REST.

## Testing and measured results

Tests cover window boundaries, flags, retransmissions, scoring, idempotency,
transaction rollback, alert persistence, capture lifecycle, API contracts and
benchmark calculations. The Kali WSL screenshot records 28 passing tests. Live packet access was denied in that session. See the verification record for the separate lab context.

The benchmark uses 72 traces each for tuning and held-out evaluation, with
separate seeds. An observed detection makes the trace predicted suspicious.
For default thresholds, the held-out confusion counts were TP 31, TN 34, FP 2,
and FN 5. Precision was 93.94%, recall 86.11%, F1 89.86%, accuracy 90.28% and
false-positive rate 5.56%. The [measurement record](../PROJECT_STATE.md)
contains all three configurations and the measured latency, throughput, CPU,
and memory. The [methodology](EVALUATION.md) explains the measurement units.

## Limitations and future scope

Fixed thresholds can flag legitimate bursts and miss slow patterns. Late records
are retained outside scoring, so ingest order matters. A long-running instance
would benefit from history retention, replay checkpoints and a controlled
multi-producer ordering strategy. The benchmark uses synthetic traces and
in-process timing. It does not establish general network detection quality or
HTTP/SQLite throughput. Test longer workloads and tune on representative,
consented data before operational use. A live VirtualBox interface still requires
administrator setup and lab verification.

## Conclusion and user instructions

SENTINEL demonstrates how recent activity and authorized authentication evidence
can become inspectable alerts and reproducible performance measurements.
Install, start, use and stop the project using the [README](../README.md). The
[helper guide](CAPTURE.md) covers separately authorized live capture.

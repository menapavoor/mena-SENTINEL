# SENTINEL IDS · Viva and demonstration guide

## 30-second introduction

SENTINEL is a local intrusion detection and risk scoring system. It looks for
many destination ports, a high rate of connection attempts, and repeated SSH
authentication failures. It keeps only the metadata needed to explain each
alert. The dashboard shows evidence, risk, and incident history. I can
demonstrate it using synthetic records and measure its performance on a
held-out dataset without generating attack traffic.

## Two-minute explanation

SENTINEL solves a simple problem. One connection attempt or failed login does
not give us enough information. A series of related events in a short time can
indicate suspicious behavior. We therefore group recent events and count
patterns using sliding time windows.

For a port scan, we count distinct destination ports from one source to one
destination. For a connection-rate anomaly, we count eligible attempts from
one source. For authentication, we count failures reported by an authorized
SSH journal or clearly labelled synthetic records. The default rules contribute
50, 30, and 40 risk points respectively. The total is capped at 100. Old
contributions expire, so the displayed risk changes with time.

FastAPI receives and validates the records. SQLite stores the records, alerts,
risk history, settings and evaluation results. The browser receives updates
over a WebSocket and reads the stored data through the API. The alert includes
the reason and evidence. A separate contract sends a recommendation to the
firewall team for policy review. The demo receiver applies no rules.

To evaluate the system, I replayed labelled synthetic traces with three
threshold configurations. The default thresholds achieved 89.86% F1 and a
5.56% false-positive rate on the held-out traces. Those figures describe this
benchmark. In the WSL demonstration, raw packet access was denied and the SSH journal was unavailable. I used synthetic events to demonstrate the IDS.

## Five-minute demonstration

| Time | Action and explanation |
| --- | --- |
| 0:00–0:40 | Start an ordinary-user demo instance with a fresh database and open Overview. Point out server health and the empty alert history. |
| 0:40–1:30 | In Simulation & Evaluation, run Normal traffic, then Port scan and Connection rate. With default settings, expect 8/0, 12/1, and 55/1 processed events/alerts respectively. Explain the grouping key for each detector. |
| 1:30–2:20 | Run Combined detections. Show 55 events, two alerts, and risk 80. In Live Monitoring, filter the event table to Simulation and contrast the recorded source with the authorized capture controls. |
| 2:20–3:15 | Open Security Alerts, inspect the destination ports or attempts, and set an alert to Acknowledged. In Detection & Risk, open the source history to show the recorded score even if the active window has expired. |
| 3:15–4:30 | Run Evaluation, select Default and Held-out evaluation, and explain TP 31, TN 34, FP 2, FN 5. Show the comparison chart and export one report. |
| 4:30–5:00 | Open Settings & System and show the configurable thresholds and API docs. Explain the mock firewall boundary and state that live capture still needs verification. |

Before the presentation, use default settings and a fresh database. For a
standalone demo from the project directory, start with
`SENTINEL_DATABASE="$(mktemp --suffix=.sqlite3)" ./start.sh` and stop with
`./stop.sh` after the demonstration.

## Individual contribution

My assigned part was intrusion detection and risk scoring. I can explain how
the detectors group events, discard expired observations, suppress duplicate
counting, and attach evidence to each rule. I can also explain the risk weights,
how alerts and scores are persisted, how the dashboard presents the results,
and how I evaluated the thresholds. Member 1 integrates as the source of
normalized monitoring records. Member 3 integrates through a recommendation
that requires validation under its own firewall policy.

## Explain the measured scores

Default thresholds detected 31 of the 36 suspicious held-out traces and missed
5. They flagged 2 of the 36 normal traces. Precision is `31 / (31 + 2)`, or
93.94%. Recall is `31 / (31 + 5)`, or 86.11%. F1 is the harmonic mean of those
two rates, equivalently `2 × 31 / (2 × 31 + 2 + 5) = 89.86%`. This rewards
finding suspicious traces while limiting false alarms. The false-positive rate
is `2 / (2 + 34) = 5.56%`. Its denominator is all normal traces, so it answers
how often normal traces were mistakenly flagged.

## 40 viva questions and answers

1. **What is an intrusion detection system?** A system that identifies activity matching suspicious rules or learned patterns and reports it for review.
2. **What problem does SENTINEL address?** It combines weak individual observations into evidence for a suspicious pattern.
3. **Does the IDS block traffic?** It produces a policy-review recommendation. The standalone receiver is inert.
4. **Which detections are implemented?** Port scan, high connection rate, and repeated SSH authentication failures.
5. **How is a port scan identified?** The engine counts unique destination ports for a source–destination IP pair during a sliding window.
6. **Why count unique ports?** Repeated access to one service should not look like discovery of many services.
7. **What is the port scan threshold?** Ten distinct ports in ten seconds by default.
8. **How is connection rate identified?** The engine counts eligible connection attempts per source during the last ten seconds.
9. **What is the default rate threshold?** Fifty attempts in ten seconds.
10. **What makes a captured TCP attempt eligible?** SYN is set and ACK, FIN, and RST are clear.
11. **How do you handle TCP retransmissions?** A short cache suppresses repeated observations of the same four-tuple.
12. **How are UDP and ICMP handled?** Capture retains them as observations. A Member 1 producer may label an independently classified UDP flow start.
13. **How are authentication failures observed?** Using trusted SSH journal records or an explicitly synthetic input.
14. **What is the default SSH rule?** Five failures in 60 seconds, contributing 40 risk points.
15. **What is a sliding window?** A changing interval of recent events, with old entries removed as event time advances.
16. **Why use a deque and counter?** The deque removes oldest entries efficiently; the counter tracks occurrences and distinct values.
17. **How is risk calculated?** Add the active detector weights per source and cap the result at 100.
18. **What happens when risk evidence gets old?** Its contribution expires unless a matching detection refreshes it.
19. **What are the default detection weights?** Port scan 50, connection rate 30, and authentication failures 40.
20. **What are the severity cutoffs?** Medium starts at 30, High at 60, and Critical at 80.
21. **Why is the combined example 80?** The two active network rules contribute 50 and 30.
22. **How is alert noise reduced?** A cooldown updates the same incident for repeated matching detections.
23. **How do you avoid counting duplicate deliveries?** The producer uses a stable ID. An exact retry returns duplicate; a changed record using that ID returns a conflict.
24. **How do you handle late events?** Store them with a late disposition and leave active scoring unchanged.
25. **Why is SQLite suitable here?** It provides local transactions and persistent history without a separate database server.
26. **What survives restarting the service?** Stored events, alert evidence and status, score history, settings, and the latest evaluation.
27. **Why use a WebSocket?** It prompts the dashboard to refresh promptly after new activity.
28. **How does Member 1 integrate?** It sends validated network-event JSON to the single or batch ingestion endpoint.
29. **How does Member 3 integrate?** It reads a recommendation with risk, evidence, and duration, then checks local firewall policy.
30. **How is raw capture isolated?** A restricted helper opens one authorized interface and drops capabilities before sending bounded frames to the metadata worker.
31. **Which traffic data is stored?** Normalized metadata such as timestamps, addresses, ports, flags and evidence.
32. **Why use synthetic traces for evaluation?** They have reproducible labels and can be replayed without network traffic.
33. **Why separate tuning and evaluation data?** Separate data helps assess whether thresholds chosen in tuning generalize to unseen traces.
34. **What are TP, TN, FP and FN?** Correct suspicious, correct normal, false alarm on normal, and missed suspicious predictions.
35. **What is precision?** The fraction of suspicious predictions that were truly suspicious.
36. **What is recall?** The fraction of truly suspicious traces that were detected.
37. **What do the measured F1 and FPR mean?** F1 was 89.86% on the default held-out benchmark, and 2 of 36 normal traces were flagged for a 5.56% FPR.
38. **How was latency measured?** From the first record to the first detection in event time for each true-positive trace.
39. **What does the throughput number include?** Python engine replay of normalized records. It excludes HTTP, SQLite and packet collection.
40. **What is a remaining limitation?** The held-out data is synthetic, and authorized lab interface capture still needs live lab verification.

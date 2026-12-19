# Local API and event stream

Base URL `http://127.0.0.1:8000` · [Swagger](http://127.0.0.1:8000/docs) · [Runtime schema](http://127.0.0.1:8000/openapi.json) · [Generated schema snapshot](examples/openapi.json) · [Route source](../sentinel_ids/api.py)

Use JSON request bodies. Keep the API local. Cross-origin mutations are rejected. List pagination uses `limit` (1–500, default 100) and `offset` (default 0, nonnegative). Replace braces with actual values. UTC timestamps need a timezone and must fall between 1970 and one minute ahead of current UTC.

## Service and authorized collectors

| Method | Path | Operation |
| --- | --- | --- |
| GET | `/api/health` | Check service and SQLite availability. |
| GET | `/api/interfaces` | List local interfaces. Availability does not grant authorization. |
| GET | `/api/monitor/status` | Read the packet collector state and error. |
| POST | `/api/monitor/start` | Select a permitted interface with a body such as `{"interface":"lab0"}`. Requires [helper setup](CAPTURE.md). |
| POST | `/api/monitor/stop` | Stop the packet collector. |
| GET | `/api/authentication/status` | Check journal availability and monitoring state. |
| POST | `/api/authentication/start` | Start the authorized journal reader when detection is enabled. |
| POST | `/api/authentication/stop` | Stop reading the journal. |
| POST | `/api/authentication/synthetic` | Submit 1–100 simulated failures as an array of objects with event_id, timestamp and source_ip. No credentials. |

## Records and incidents

| Method | Path | Operation |
| --- | --- | --- |
| POST | `/api/events` | Submit one [event](examples/event.json). Returns dispositions and alert updates. |
| POST | `/api/events/batch` | Submit an atomic array of 1–1000 [records](member1-events.json). |
| GET | `/api/events` | Page through saved records. |
| GET | `/api/alerts` | Page through incidents. Optional status filter. |
| GET | `/api/alerts/{alert_id}` | Inspect one [alert with supporting evidence](examples/alert.json). |
| PATCH | `/api/alerts/{alert_id}/status` | Send e.g. `{"status":"Investigating"}`. Allowed values are New, Acknowledged, Investigating, Resolved and False positive. |
| GET | `/api/alerts/{alert_id}/recommendation` | Produce a recommendation for independent policy review. |
| POST | `/api/integration/firewall/mock` | Validate and echo the recommendation in a [mock receipt](examples/mock.json). No rules are applied. |
| GET | `/api/risk-scores` | Page through source scores. |
| GET | `/api/risk-scores/{source}` | Supply an IPv4 or IPv6 address for its current score and paginated history. |
| GET | `/api/statistics` | Read overview counters and activity summaries. |

## Configuration and experiments

| Method | Path | Operation |
| --- | --- | --- |
| GET | `/api/settings` | Inspect active detector settings. |
| PUT | `/api/settings` | Submit a complete settings object. Omitted fields can revert to defaults. Changed settings start fresh windows and retain history. |
| GET | `/api/simulation/scenarios` | List scenario names. |
| POST | `/api/simulation/start/{name}` | Run normal, port_scan, connection_rate or combined. Optional timezone-aware start query parameter. Writes synthetic records. |
| GET | `/api/evaluation/results` | Retrieve the latest saved benchmark. |
| POST | `/api/evaluation/run` | Run a separate evaluation process and save the report. One at a time, 45-second timeout. |
| GET | `/api/evaluation/export/{format}` | Download the latest report as json or csv. Run evaluation first. |

Rules allow windows of 1–86400 seconds, positive thresholds and weights from 0 to 100. Cooldown defaults to 30 seconds and retransmission suppression to 3 seconds. Severity cutoffs must increase and stay within 1–100. See [settings](../sentinel_ids/settings.py).

**WebSocket** at `ws://127.0.0.1:8000/ws/live` sends a snapshot of statistics and up to 100 alerts, then update or settings messages. Use the dashboard’s same-origin connection. A rejected origin closes with 1008. A slow subscriber can receive 1013. Reconnect and refresh from REST.

## Try the local demo

Run from the repository root with the default services running and a fresh demo database. These requests check health, run the combined scenario once and read its stored alerts.

```bash
base=http://127.0.0.1:8000
curl -fsS "$base/api/health"
curl -fsS -X POST "$base/api/simulation/start/combined"
curl -fsS "$base/api/alerts?limit=2"
```

Copy an alert_id into the shell variable below. The first request retrieves the recommendation. The pipe sends that JSON to the inert receiver using the project interpreter.

```bash
ALERT_ID='replace-with-returned-uuid'
curl -fsS "$base/api/alerts/$ALERT_ID/recommendation" | .venv/bin/python -m sentinel_ids.firewall
```

The [integration guide](INTEGRATION.md) covers exact retries, late events, the batch command and recommendation durations. The example event is an independent integration input. The example alert and mock receipt came from a separate in-memory combined simulation using a fixed timestamp.

| HTTP status | Common cause |
| --- | --- |
| 403 | Cross-origin write or denied packet access |
| 404 | Unknown alert or scenario, or export before evaluation |
| 409 | Conflicting event ID, active collector conflict, disabled SSH detector or busy evaluation |
| 422 | Invalid payload, interface, format or time |
| 503 | Database, collector, journal or evaluation unavailable |

# SENTINEL integration

## Member 1 event ingestion

Send JSON to `POST /api/events` for one record or `POST /api/events/batch`
for an array of 1–1000 records. The API binds to localhost by default.
Use Swagger at `http://127.0.0.1:8000/docs` for the OpenAPI contract.

| Field | Format |
| --- | --- |
| `event_id` | Required, stable producer-specific ID, 1–128 characters |
| `timestamp` | Required, timezone-aware RFC 3339 timestamp. UTC recommended |
| `source_ip`, `destination_ip` | Required IPv4 or IPv6 address strings |
| `protocol` | `TCP`, `UDP`, `ICMP`, or `ICMPV6`. Default `TCP` |
| `source_port`, `destination_port` | Integer 0–65535. Both required for connection attempts |
| `packet_size` | Nonnegative integer in bytes. Default zero if unknown |
| `tcp_flags` | TCP flags such as `S`, `SA`, `A`. Omit for other protocols |
| `event_type` | `connection_attempt` or `packet`. Set explicitly |
| `interface` | Optional interface name |
| `event_source` | Producer label such as `member1:packet-monitor` |
| `capture_mode` | Use `integration` for Member 1 records |

For TCP count only an initial SYN with ACK, FIN, and RST clear. Mark all other
packets as `packet`. Mark passive UDP and ICMP observations as `packet`. A
producer that independently tracks UDP flow starts may submit UDP attempts.
Include only metadata. Extra fields, including payloads, are rejected.
IPv4 and IPv6 addresses and timestamps are normalized by the API.

From the project root, submit the [sample JSON batch](member1-events.json) to a
fresh test database:

```sh
curl -fsS http://127.0.0.1:8000/api/events/batch \
  -H 'Content-Type: application/json' --data-binary @docs/member1-events.json
```

Samples have fixed timestamps and documentation-only addresses. For a new live
submission use current event times and fresh IDs. Batches are atomic and sorted
internally, with dispositions returned in request order. `processed` enters the
engine, `duplicate` is an exact retry, and `late` is retained outside scoring.
Reusing an ID with changed data returns 409 and rolls back the batch. Invalid
records return 422. Use stable IDs on retry. The response includes alert updates.

## Member 3 recommendation and mock receiver

Fetch `GET /api/alerts/{alert_id}/recommendation`. The contract includes the
alert UUID, source IP, risk score, supporting evidence,
`suggested_duration_seconds`, `policy_validation_required: true`, and a
`simulation_only` marker. The deterministic duration is 0, 300, 900, or 1800
seconds by score from 0, 30, 60, and 80 respectively. Resolved and false-positive
alerts have duration zero. Validate scope, allowlists, incident status,
simulation provenance, and local policy before considering any response.

For the standalone demonstration, substitute an existing alert ID:

```sh
curl -fsS "http://127.0.0.1:8000/api/alerts/$ALERT_ID/recommendation" |
  .venv/bin/python -m sentinel_ids.firewall
```

The same JSON can be posted to `/api/integration/firewall/mock`. Both mock
interfaces confirm receipt for policy review and return `applied: false`.

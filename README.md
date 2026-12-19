# SENTINEL – Intelligent Network Defense System

**ITCS · Intrusion detection and risk scoring · Individual module**

[Run locally](docs/INSTALLATION.md) · [Screenshots](docs/GALLERY.md) · [API](docs/API.md) · [Results](PROJECT_STATE.md) · [Viva](docs/VIVA.md)

SENTINEL turns recent connection attempts and SSH failures into incidents an investigator can explain. It records which rule fired, which observations supported it and how much each rule contributed to a source’s risk score.

![Dashboard after 71 synthetic events, showing two critical alerts](docs/screenshots/overview.png)

*Why are two critical alerts still open when current risk is zero?* A risk score describes recent activity. An incident preserves evidence for review after that activity stops. The [walkthrough](docs/GALLERY.md) follows one simulated source from its first alert through score expiry.

## Scope

This repository contains the detection and scoring component of a group project, its local dashboard, collectors, tests and integration examples. It accepts metadata from the separate monitoring component and provides recommendations for the firewall component. **The mock receiver applies no rules.** Real nftables enforcement and automated blocking belong to a separate project component.

| Evidence | Result |
| --- | --- |
| Kali WSL test run | 28 tests passed in 1.810 s |
| Default held-out evaluation | 65/72 synthetic traces classified correctly, 90.3% accuracy and 89.9% F1 |
| Combined scenario | 55 events processed, two critical incidents, maximum risk 80/100 |
| Collection in the demonstrated WSL session | Raw capture denied and SSH journal unavailable. Simulation and API ingestion remain usable. |

## Run the demo

Use a Linux Bash terminal in the directory containing `install.sh`. Install Python 3.11+ with venv, Node.js 22.12+ with npm, curl and util-linux first. [Windows and Kali setup](docs/INSTALLATION.md) covers WSL, VS Code and troubleshooting.

```bash
bash install.sh --with-tests
bash start.sh
```

1. Open the [dashboard](http://127.0.0.1:5173). Confirm the backend, SQLite and WebSocket indicators in **Settings & System**.
2. Under **Simulation & Evaluation**, choose **Normal traffic** and click **Run scenario**. With default settings and a fresh window, eight events should produce no detections.
3. Choose **Combined detections**, run it once and inspect **Execution results**. The simulation passes synthetic records through the IDS without transmitting network packets.
4. In **Security Alerts**, clear the filters and select a row. Compare its evidence with **Detection & Risk**. Return to **Overview** to inspect totals.
5. Scroll to **Academic evaluation** and click **Run evaluation** for the independent synthetic benchmark. Choose the held-out split and Default. Export CSV or JSON if needed.

Stop both local services with `bash stop.sh`. Keep the database and runtime logs private.

## How a detection becomes an incident

```mermaid
flowchart TD
  A["Simulation or integration API"] --> C["Validate metadata and order events"]
  B["Authorized packet or SSH collector"] --> C
  C --> D["Sliding windows and source risk"]
  D --> E[("SQLite events, scores and alerts")]
  E --> F["FastAPI and WebSocket dashboard"]
  E --> G["Recommendation for policy review"]
  G --> H["Mock receiver · no enforcement"]
```

| Default rule | Grouping and trigger | Weight |
| --- | --- | ---: |
| Port scan | One source reaches 10 distinct ports on one host in 10 seconds | +50 |
| Connection burst | One source makes 50 eligible attempts in 10 seconds | +30 |
| SSH failures | Five failures for a source and collection mode in 60 seconds | +40 |

Each active rule contributes once per source. Matches refresh expiry. The score is capped at 100. Medium begins at 30, High at 60 and Critical at 80. A scan and a burst give **50 + 30 = 80**. The two incident rows share this source score. Adding the rows would count the same evidence twice.

![Two simulated incidents with a shared risk of 80](docs/screenshots/alerts.png)

The engine uses event-time windows, suppresses TCP retransmissions and retains late records outside scoring. See the [academic report](docs/REPORT.md) for the data flow, pseudocode, complexity, SQLite schema, limitations and future work.

## Technology and project guide

| Layer | Implementation |
| --- | --- |
| Processing | Python, chronological queues, counters and expiry tracking |
| Collection | Linux C helper, Scapy metadata decoding and optional SSH journal reader |
| Services | FastAPI, Pydantic, Uvicorn, WebSockets and SQLite |
| Dashboard | React, TypeScript, Vite, HTML, CSS and Recharts |
| Verification | Python unittest, HTTPX, TypeScript checks and synthetic replay |

| Guide | What it covers |
| --- | --- |
| [Repository map](docs/FILES.md) | All tracked paths and source responsibilities |
| [Setup](docs/INSTALLATION.md) · [Capture](docs/CAPTURE.md) | Dependencies, services, permissions and local safety |
| [API](docs/API.md) · [Integration](docs/INTEGRATION.md) | Every HTTP operation, stream, event schema and mock response |
| [Testing and results](PROJECT_STATE.md) · [Method](docs/EVALUATION.md) | Confusion matrix, thresholds, measurement limits and replication |
| [Gallery](docs/GALLERY.md) · [Viva](docs/VIVA.md) | Demonstration screenshots, presentation script and 40 questions |

## What the demo establishes

The module can distinguish routine synthetic activity from a combined scan and burst and retain evidence after risk expires. Thresholds can miss slow patterns or flag legitimate bursts. Further work includes testing on authorized representative workloads, limiting history growth and validating collection on the intended Linux interface. Keep the service local and use synthetic data for public demonstrations.

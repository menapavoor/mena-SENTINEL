# SENTINEL walkthrough

The images show a local Kali WSL demonstration. Browser chrome and personal terminal paths have been omitted. All displayed event addresses belong to synthetic examples. Times in the app are UTC.

## Installation

npm added 128 packages in 34 seconds and warned that the esbuild 0.28.2 postinstall script was blocked. Installation completed. See [setup](INSTALLATION.md) before changing policy.

![Installation](screenshots/install.png)

## Startup

The launcher reported separate loopback URLs for the dashboard and API documentation.

![Startup](screenshots/launch.png)

## Automated tests

All 28 tests completed in 1.810 seconds. This measures test completion, not detection accuracy.

![Automated tests](screenshots/tests.png)

## First launch

The stream is connected. No records have reached the engine yet. Empty charts are expected.

![First launch](screenshots/initial.png)

## Swagger UI

SENTINEL IDS 0.1.0 exposes an OpenAPI 3.1 schema. This image shows the first operations. See the [full endpoint list](API.md).

![Swagger UI](screenshots/swagger.png)

## Service health

Backend and SQLite were operational and the WebSocket connected. Saving settings starts new windows and keeps historical data.

![Service health](screenshots/settings.png)

## Four scenarios

Choose a card, then run the scenario. All four use synthetic records without sending packets.

![Four scenarios](screenshots/scenarios.png)

## Normal traffic

All eight records were processed. No late records, duplicates or detections appeared.

![Normal traffic](screenshots/normal.png)

## Live Monitoring

The latest 500 records can be searched and filtered. The visible rows are simulations. Raw access on eth0 was denied and the API user had no readable SSH journal.

![Live Monitoring](screenshots/monitoring.png)

## Rule cards

The two network thresholds use ten-second windows. No source has a score yet.

![Rule cards](screenshots/rules.png)

## Empty incident history

Search and filter by severity or status. No alerts have been stored.

![Empty incident history](screenshots/empty.png)

## After ordinary activity

The normal scenario produced no scored sources or evidence.

![After ordinary activity](screenshots/baseline-risk.png)

## Alert filters

Medium and False positive narrow the view. Choose All severities and All statuses before checking a new critical incident.

![Alert filters](screenshots/filters.png)

## Overview before detection

The cumulative counter reached 16 processed events with zero alerts.

![Overview before detection](screenshots/baseline.png)

## Combined detections

All 55 records were processed. Both expected rules fired with a peak of 80. No duplicates or late records appeared.

![Combined detections](screenshots/combined.png)

## Incident history

The port scan appeared at 20:50:49 and the rate alert at 20:50:53. Both show New and Critical for the same simulated source.

![Incident history](screenshots/alerts.png)

## After detection

16 earlier events plus 55 new records give 71. The graph groups activity into five-minute buckets. Both open alerts are critical.

![After detection](screenshots/overview.png)

## Score expiry

Active contributions have expired. Current risk is zero while the two incident records still show 80. Select a row to inspect evidence.

![Score expiry](screenshots/expiry.png)

## Academic evaluation

Scroll past the scenario panel to run the separate labelled benchmark.

![Academic evaluation](screenshots/evaluation-control.png)

## Held-out results

Default settings classified 65 of 72 traces correctly. This panel also provides CSV and JSON downloads.

![Held-out results](screenshots/benchmark.png)

## Threshold comparison

Sensitive was selected on tuning data. Default had the highest held-out F1. Conservative missed more suspicious traces while producing zero false positives here.

![Threshold comparison](screenshots/thresholds.png)


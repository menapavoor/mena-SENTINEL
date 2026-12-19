# Repository map

The distribution includes only source, setup files, tests and documentation. Local databases, environments, installed packages, build products and logs are omitted.

## Project root

Start and stop the local services here. The requirements files separate runtime and test dependencies.

- [.gitattributes](../.gitattributes)
- [.gitignore](../.gitignore)
- [AGENTS.md](../AGENTS.md)
- [PROJECT_STATE.md](../PROJECT_STATE.md)
- [README.md](../README.md)
- [install.sh](../install.sh)
- [requirements-test.txt](../requirements-test.txt)
- [requirements.txt](../requirements.txt)
- [start.sh](../start.sh)
- [stop.sh](../stop.sh)

## .vscode

Linux tasks for VS Code.

- [tasks.json](../.vscode/tasks.json)

## sentinel_ids

api defines the routes. events validates records. engine owns sliding windows and scores. store handles SQLite and replay. settings defines defaults. capture and collectors handle optional inputs. simulation and evaluation produce synthetic workloads. firewall provides an inert contract.

- [__init__.py](../sentinel_ids/__init__.py)
- [__main__.py](../sentinel_ids/__main__.py)
- [api.py](../sentinel_ids/api.py)
- [capture.py](../sentinel_ids/capture.py)
- [collectors.py](../sentinel_ids/collectors.py)
- [engine.py](../sentinel_ids/engine.py)
- [evaluation.py](../sentinel_ids/evaluation.py)
- [events.py](../sentinel_ids/events.py)
- [firewall.py](../sentinel_ids/firewall.py)
- [settings.py](../sentinel_ids/settings.py)
- [simulation.py](../sentinel_ids/simulation.py)
- [store.py](../sentinel_ids/store.py)

## frontend

Vite configuration, entry point and locked packages.

- [index.html](../frontend/index.html)
- [package-lock.json](../frontend/package-lock.json)
- [package.json](../frontend/package.json)
- [tsconfig.json](../frontend/tsconfig.json)
- [vite.config.ts](../frontend/vite.config.ts)

## frontend/src

Dashboard components, client requests and styles.

- [CollectionControls.tsx](../frontend/src/CollectionControls.tsx)
- [Evaluation.tsx](../frontend/src/Evaluation.tsx)
- [Monitoring.tsx](../frontend/src/Monitoring.tsx)
- [Operations.tsx](../frontend/src/Operations.tsx)
- [Overview.tsx](../frontend/src/Overview.tsx)
- [api.ts](../frontend/src/api.ts)
- [main.tsx](../frontend/src/main.tsx)
- [styles.css](../frontend/src/styles.css)
- [ui.tsx](../frontend/src/ui.tsx)

## native

Restricted Linux capture helper, build script and isolated smoke test.

- [build-capture.sh](../native/build-capture.sh)
- [sentinel-capture.c](../native/sentinel-capture.c)
- [smoke-veth.py](../native/smoke-veth.py)

## scripts

Shared service process management.

- [processes.sh](../scripts/processes.sh)

## tests

Backend, engine, integration and packet processing tests.

- [test_backend.py](../tests/test_backend.py)
- [test_engine.py](../tests/test_engine.py)
- [test_final_milestone.py](../tests/test_final_milestone.py)
- [test_live.py](../tests/test_live.py)

## docs

Guides and a sample integration batch.

- [API.md](API.md)
- [CAPTURE.md](CAPTURE.md)
- [EVALUATION.md](EVALUATION.md)
- [FILES.md](FILES.md)
- [GALLERY.md](GALLERY.md)
- [INSTALLATION.md](INSTALLATION.md)
- [INTEGRATION.md](INTEGRATION.md)
- [REPORT.md](REPORT.md)
- [VIVA.md](VIVA.md)
- [member1-events.json](member1-events.json)

## docs/examples

Generated contracts, example responses and independent benchmark data.

- [alert.json](examples/alert.json)
- [event.json](examples/event.json)
- [metrics.csv](examples/metrics.csv)
- [mock.json](examples/mock.json)
- [openapi.json](examples/openapi.json)
- [replay.json](examples/replay.json)

## docs/screenshots

Cropped demonstration evidence in the walkthrough.

- [alerts.png](screenshots/alerts.png)
- [baseline-risk.png](screenshots/baseline-risk.png)
- [baseline.png](screenshots/baseline.png)
- [benchmark.png](screenshots/benchmark.png)
- [combined.png](screenshots/combined.png)
- [empty.png](screenshots/empty.png)
- [evaluation-control.png](screenshots/evaluation-control.png)
- [expiry.png](screenshots/expiry.png)
- [filters.png](screenshots/filters.png)
- [initial.png](screenshots/initial.png)
- [install.png](screenshots/install.png)
- [launch.png](screenshots/launch.png)
- [monitoring.png](screenshots/monitoring.png)
- [normal.png](screenshots/normal.png)
- [overview.png](screenshots/overview.png)
- [rules.png](screenshots/rules.png)
- [scenarios.png](screenshots/scenarios.png)
- [settings.png](screenshots/settings.png)
- [swagger.png](screenshots/swagger.png)
- [tests.png](screenshots/tests.png)
- [thresholds.png](screenshots/thresholds.png)


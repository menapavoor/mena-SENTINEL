"""Local HTTP and WebSocket interface for the IDS."""

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address, IPv6Address
import json
from pathlib import Path
import sqlite3
import sys
from typing import Annotated, Literal

from anyio import create_task_group
from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse, Response
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .capture import interfaces
from .collectors import Collector, capture_command, journal_availability, parse_journal
from .evaluation import as_csv
from .firewall import Recommendation, mock_receive, recommendation
from .events import AuthenticationEvent, Event, NetworkEvent
from .settings import Settings
from .simulation import SCENARIOS, scenario
from .store import EventConflict, Store

AlertStatus = Literal["New", "Acknowledged", "Investigating", "Resolved", "False positive"]
Limit = Annotated[int, Query(ge=1, le=500)]
Offset = Annotated[int, Query(ge=0)]
LOOPBACK_HOSTS = ("localhost", "127.0.0.1")


class EventPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(min_length=1, max_length=128)
    timestamp: AwareDatetime
    source_ip: IPv4Address | IPv6Address
    destination_ip: IPv4Address | IPv6Address
    protocol: Literal["TCP", "UDP", "ICMP", "ICMPV6"] = "TCP"
    source_port: int | None = Field(default=None, ge=0, le=65535, strict=True)
    destination_port: int | None = Field(default=None, ge=0, le=65535, strict=True)
    packet_size: int = Field(default=0, ge=0, strict=True)
    tcp_flags: str | None = Field(default=None, max_length=16)
    event_type: Literal["connection_attempt", "packet"] = "connection_attempt"
    interface: str | None = Field(default=None, max_length=128)
    event_source: str = Field(default="unknown", min_length=1, max_length=128)
    capture_mode: str = Field(default="integration", min_length=1, max_length=64)

    def event(self) -> NetworkEvent:
        return NetworkEvent(**self.model_dump(mode="json", exclude={"timestamp"}),
                            timestamp=self.timestamp)


class StatusUpdate(BaseModel):
    status: AlertStatus


class CaptureSelection(BaseModel):
    interface: str = Field(min_length=1, max_length=64)


class SyntheticAuthentication(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(min_length=1, max_length=128)
    timestamp: AwareDatetime
    source_ip: IPv4Address | IPv6Address


def create_app(
    database: str | Path = "sentinel.sqlite3", excluded_capture_ports: tuple[int, ...] = (8000, 5173),
) -> FastAPI:
    subscribers: set[asyncio.Queue] = set()
    evaluation_lock = asyncio.Lock()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.store = Store(database)
        app.state.capture = Collector(ingest)
        app.state.authentication = Collector(ingest)
        try:
            yield
        finally:
            await asyncio.gather(app.state.capture.stop(), app.state.authentication.stop())
            app.state.store.close()

    app = FastAPI(title="SENTINEL IDS", lifespan=lifespan)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(LOOPBACK_HOSTS))

    @app.middleware("http")
    async def local_mutations(request: Request, call_next):
        origin = request.headers.get("origin")
        if (request.method in {"POST", "PUT", "PATCH", "DELETE"} and origin
            and origin != f"{request.url.scheme}://{request.headers.get('host', '')}"):
            return JSONResponse({"detail": "Cross-origin mutations are not allowed."}, status_code=403)
        return await call_next(request)


    def store() -> Store:
        return app.state.store

    def publish(kind: str, alerts: list[dict]) -> None:
        if not subscribers:
            return
        message = {"type": kind, "alerts": alerts, "statistics": store().statistics()}
        for queue in subscribers:
            if queue.full():
                # A slow client can reconnect and recover its history through REST.
                while not queue.empty():
                    queue.get_nowait()
                queue.put_nowait(None)
            else:
                queue.put_nowait(message)

    def ingest(events: tuple[Event, ...]) -> dict:
        now = datetime.now(timezone.utc)
        if any(event.timestamp.year < 1970 or event.timestamp > now + timedelta(minutes=1)
               for event in events):
            raise HTTPException(422, "timestamps must be between 1970 and one minute ahead of UTC")
        try:
            result = store().ingest(events)
        except EventConflict as exc:
            raise HTTPException(409, str(exc)) from exc
        if any(event["disposition"] != "duplicate" for event in result["events"]):
            publish("update", result["alerts"])
        return result

    def normalize(payload: EventPayload) -> NetworkEvent:
        try:
            return payload.event()
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc

    @app.get("/api/health")
    async def health():
        try:
            if store().healthy():
                return {"status": "ok", "database": "ok"}
        except sqlite3.Error as exc:
            raise HTTPException(503, "database unavailable") from exc
        raise HTTPException(503, "database unavailable")

    @app.get("/api/interfaces")
    async def network_interfaces():
        return interfaces()

    @app.get("/api/monitor/status")
    async def monitor_status():
        return app.state.capture.status()

    @app.post("/api/monitor/start")
    async def start_capture(payload: CaptureSelection):
        if payload.interface not in interfaces():
            raise HTTPException(422, "Select an available authorized lab interface.")
        collector = app.state.capture
        if collector.process is not None and collector.interface != payload.interface:
            raise HTTPException(409, "Stop the current capture before changing interfaces.")
        try:
            command = capture_command(payload.interface, excluded_capture_ports)
        except ValueError as exc:
            raise HTTPException(503, str(exc)) from exc

        def parse(record):
            event = EventPayload.model_validate(record).event()
            if event.capture_mode != "live" or event.interface != payload.interface:
                raise ValueError("invalid capture metadata")
            return event

        status = await collector.start(command, parse, payload.interface, wait_ready=True)
        if status["state"] == "permission_denied":
            raise HTTPException(403, status["error"])
        if status["state"] != "running":
            raise HTTPException(503, status["error"])
        return status

    @app.post("/api/monitor/stop")
    async def stop_capture():
        return await app.state.capture.stop()

    @app.get("/api/authentication/status")
    async def authentication_status():
        _, reason = journal_availability()
        return {
            **app.state.authentication.status(),
            "enabled": store().settings.authentication_enabled,
            "journal_available": reason is None,
            "unavailable_reason": reason,
        }

    @app.post("/api/authentication/start")
    async def start_authentication():
        if not store().settings.authentication_enabled:
            raise HTTPException(409, "Enable the authentication detector in settings first.")
        journalctl, reason = journal_availability()
        if journalctl is None:
            raise HTTPException(503, reason)
        command = (journalctl, "--system", "--follow", "--lines=0", "--output=json",
                   "--no-pager", "--unit=ssh.service", "--unit=sshd.service")
        return await app.state.authentication.start(command, parse_journal)

    @app.post("/api/authentication/stop")
    async def stop_authentication():
        return await app.state.authentication.stop()

    @app.post("/api/authentication/synthetic")
    async def synthetic_authentication(
        payload: Annotated[list[SyntheticAuthentication], Field(min_length=1, max_length=100)],
    ):
        try:
            records = tuple(AuthenticationEvent(event.event_id, event.timestamp, str(event.source_ip))
                            for event in payload)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        return ingest(records)

    @app.post("/api/events")
    async def post_event(payload: EventPayload):
        return ingest((normalize(payload),))

    @app.post("/api/events/batch")
    async def post_batch(payload: Annotated[list[EventPayload], Field(min_length=1, max_length=1000)]):
        return ingest(tuple(map(normalize, payload)))

    @app.get("/api/events")
    async def events(limit: Limit = 100, offset: Offset = 0):
        return store().events(limit, offset)

    @app.get("/api/alerts")
    async def alerts(limit: Limit = 100, offset: Offset = 0, status: AlertStatus | None = None):
        return store().alerts(limit, offset, status)

    @app.get("/api/alerts/{alert_id}")
    async def alert(alert_id: str):
        result = store().alert(alert_id)
        if result is None:
            raise HTTPException(404, "alert not found")
        return result

    @app.patch("/api/alerts/{alert_id}/status")
    async def alert_status(alert_id: str, payload: StatusUpdate):
        result = store().set_alert_status(alert_id, payload.status)
        if result is None:
            raise HTTPException(404, "alert not found")
        publish("update", [result])
        return result

    @app.get("/api/alerts/{alert_id}/recommendation")
    async def firewall_recommendation(alert_id: str):
        record = store().alert(alert_id)
        if record is None:
            raise HTTPException(404, "alert not found")
        return recommendation(record)

    @app.post("/api/integration/firewall/mock")
    async def mock_firewall(payload: Recommendation):
        return mock_receive(payload)

    @app.get("/api/evaluation/results")
    async def evaluation_results():
        return store().evaluation()

    @app.post("/api/evaluation/run")
    async def evaluate():
        if evaluation_lock.locked():
            raise HTTPException(409, "An evaluation is already running.")
        async with evaluation_lock:
            process = await asyncio.create_subprocess_exec(
                sys.executable, "-m", "sentinel_ids.evaluation",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
            )
            try:
                output, _ = await asyncio.wait_for(process.communicate(), timeout=45)
            except TimeoutError as exc:
                process.kill()
                await process.wait()
                raise HTTPException(503, "Evaluation timed out.") from exc
            except asyncio.CancelledError:
                if process.returncode is None:
                    process.kill()
                    await process.wait()
                raise
            if process.returncode:
                raise HTTPException(503, "Evaluation process failed.")
            report = json.loads(output)
            report["measured_at"] = datetime.now(timezone.utc).isoformat()
            store().save_evaluation(report)
            return report

    @app.get("/api/evaluation/export/{format}")
    async def export_evaluation(format: Literal["json", "csv"]):
        report = store().evaluation()
        if report is None:
            raise HTTPException(404, "Run an evaluation before exporting.")
        body = as_csv(report) if format == "csv" else json.dumps(report, indent=2)
        media_type = "text/csv" if format == "csv" else "application/json"
        return Response(body, media_type=media_type, headers={
            "Content-Disposition": f'attachment; filename="sentinel-evaluation.{format}"',
        })

    @app.get("/api/risk-scores")
    async def scores(limit: Limit = 100, offset: Offset = 0):
        return store().risk_scores(limit, offset)

    @app.get("/api/risk-scores/{source}")
    async def score(source: IPv4Address | IPv6Address, limit: Limit = 100, offset: Offset = 0):
        return {**store().risk(str(source)),
                "history": store().risk_history(str(source), limit, offset)}

    @app.get("/api/statistics")
    async def statistics():
        return store().statistics()

    @app.get("/api/settings")
    async def settings():
        return store().settings

    @app.put("/api/settings")
    async def update_settings(payload: Settings):
        if store().set_settings(payload):
            if not payload.authentication_enabled:
                await app.state.authentication.stop()
            publish("settings", [])
        return store().settings

    @app.get("/api/simulation/scenarios")
    async def scenarios():
        return SCENARIOS

    @app.post("/api/simulation/start/{name}")
    async def simulate(name: str, start: AwareDatetime | None = None):
        if name not in SCENARIOS:
            raise HTTPException(404, "unknown scenario")
        if start is None:
            start = datetime.now(timezone.utc) - timedelta(seconds=6)
            if store().watermark is not None:
                start = max(start, store().watermark + timedelta(microseconds=1))
        # Check before adding offsets to caller-supplied timestamps.
        if start.year < 1970 or start > datetime.now(timezone.utc) + timedelta(minutes=1):
            raise HTTPException(422, "simulation start is outside the accepted timestamp range")
        return ingest(scenario(name, start))

    @app.websocket("/ws/live")
    async def live(socket: WebSocket):
        origin = socket.headers.get("origin")
        if origin and origin != f"{'https' if socket.url.scheme == 'wss' else 'http'}://{socket.headers['host']}":
            await socket.close(code=1008)
            return
        await socket.accept()
        queue = asyncio.Queue(maxsize=32)
        subscribers.add(queue)
        try:
            async with create_task_group() as tasks:
                async def watch_disconnect():
                    while (await socket.receive())["type"] != "websocket.disconnect":
                        pass
                    tasks.cancel_scope.cancel()

                tasks.start_soon(watch_disconnect)
                try:
                    await socket.send_json({
                        "type": "snapshot",
                        "alerts": store().alerts(100, 0),
                        "statistics": store().statistics(),
                    })
                    while (message := await queue.get()) is not None:
                        await socket.send_json(message)
                    await socket.close(code=1013)
                except WebSocketDisconnect:
                    pass
                finally:
                    tasks.cancel_scope.cancel()
        finally:
            subscribers.remove(queue)

    return app

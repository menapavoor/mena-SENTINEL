"""Supervise isolated capture and read allowlisted SSH journal metadata."""

import asyncio
from collections.abc import Callable
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import sys
from uuid import NAMESPACE_URL, uuid5

from .events import AuthenticationEvent, Event

FAILED_SSH = re.compile(
    r"^Failed (?:password|publickey|keyboard-interactive(?:/pam)?) for "
    r"(?:invalid user )?\S+ from ([0-9A-Fa-f:.]+) port \d+(?: ssh2.*)?$"
)


def parse_journal(record: dict) -> AuthenticationEvent | None:
    if record.get("_SYSTEMD_UNIT") not in {"ssh.service", "sshd.service"}:
        return None
    if record.get("_COMM") not in {"sshd", "sshd-session", "sshd-auth"}:
        return None
    message, cursor = record.get("MESSAGE"), record.get("__CURSOR")
    if not isinstance(message, str) or not isinstance(cursor, str) or not cursor:
        return None
    match = FAILED_SSH.fullmatch(message)
    if not match:
        return None
    try:
        timestamp = datetime.fromtimestamp(int(record["__REALTIME_TIMESTAMP"]) / 1e6, timezone.utc)
        return AuthenticationEvent(
            f"journal:{uuid5(NAMESPACE_URL, cursor)}", timestamp, match[1], "journald:sshd", "live",
        )
    except (ValueError, TypeError, KeyError, OverflowError, OSError):
        return None


def journal_availability() -> tuple[str | None, str | None]:
    journalctl = shutil.which("journalctl")
    if not journalctl:
        return None, "journalctl is unavailable."
    locations = (Path("/run/log/journal"), Path("/var/log/journal"))
    if any(os.access(file, os.R_OK) for location in locations
           for file in location.glob("*/system.journal")):
        return journalctl, None
    return None, "No readable system journal is available to the API user."


def capture_command(interface: str, excluded_ports: tuple[int, ...]) -> tuple[str, ...]:
    options = tuple(argument for port in excluded_ports for argument in ("--exclude-port", str(port)))
    launcher = os.environ.get("SENTINEL_CAPTURE_LAUNCHER")
    if launcher:
        if not Path(launcher).is_absolute():
            raise ValueError("SENTINEL_CAPTURE_LAUNCHER must be an absolute executable path.")
        return (launcher, interface, *options)
    return (sys.executable, "-m", "sentinel_ids.capture", interface, *options)


class Collector:
    def __init__(self, ingest: Callable[[tuple[Event, ...]], object]):
        self.ingest = ingest
        self.process: asyncio.subprocess.Process | None = None
        self.task: asyncio.Task | None = None
        self.lock = asyncio.Lock()
        self.state = "idle"
        self.error: str | None = None
        self.interface: str | None = None
        self.records = 0
        self.stopping = False

    def status(self) -> dict:
        return {"state": self.state, "error": self.error, "interface": self.interface,
                "records": self.records}

    async def start(self, command: tuple[str, ...], parse: Callable[[dict], Event | None],
                    interface: str | None = None, wait_ready: bool = False) -> dict:
        async with self.lock:
            if self.process is not None:
                return self.status()
            self.interface = interface
            self.records = 0
            self.error = None
            self.stopping = False
            self.state = "starting"
            try:
                self.process = await asyncio.create_subprocess_exec(
                    *command, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.DEVNULL, limit=128 * 1024,
                )
                if wait_ready:
                    first = await asyncio.wait_for(self.process.stdout.readline(), timeout=5)
                    message = json.loads(first) if first else {}
                    if not message.get("ready"):
                        self.error = message.get("error") or "Capture worker exited during startup."
                        self.state = "permission_denied" if message.get("permission") else "error"
                        await self._terminate()
                        self.process = None
                        return self.status()
                self.state = "running"
                self.task = asyncio.create_task(self._read(self.process, parse))
            except (OSError, TimeoutError, ValueError):
                self.error = "Could not start the collector. Check its executable and permissions."
                self.state = "error"
                await self._terminate()
                self.process = None
            return self.status()

    async def _read(self, process: asyncio.subprocess.Process, parse: Callable) -> None:
        pending_read = asyncio.create_task(process.stdout.readline())
        try:
            while True:
                line = await pending_read
                if not line:
                    break
                events = []
                deadline = asyncio.get_running_loop().time() + 0.08
                while line:
                    record = json.loads(line)
                    if "error" in record:
                        self.error = record["error"]
                        break
                    event = parse(record)
                    if event is not None:
                        events.append(event)
                    pending_read = asyncio.create_task(process.stdout.readline())
                    remaining = deadline - asyncio.get_running_loop().time()
                    if remaining <= 0 or len(events) >= 100:
                        break
                    ready, _ = await asyncio.wait((pending_read,), timeout=remaining)
                    if not ready:
                        break
                    line = pending_read.result()
                if events:
                    result = self.ingest(tuple(events))
                    self.records += sum(item["disposition"] == "processed" for item in result["events"])
                if self.error or not line:
                    break
        except Exception:
            self.error = "Collector could not process its metadata stream."
        finally:
            if not pending_read.done():
                pending_read.cancel()
                await asyncio.gather(pending_read, return_exceptions=True)
            await self._terminate()
            self.process = None
            self.state = "idle" if self.stopping else "error"
            if not self.stopping and not self.error:
                self.error = "Collector exited. Verify that the source is still available."

    async def _terminate(self) -> None:
        process = self.process
        if process is None or process.returncode is not None:
            return
        try:
            process.terminate()
            await asyncio.wait_for(process.wait(), timeout=3)
        except ProcessLookupError:
            pass
        except TimeoutError:
            try:
                process.kill()
            except ProcessLookupError:
                pass
            if process.stdout is not None:
                await process.stdout.read()
            await process.wait()

    async def stop(self) -> dict:
        async with self.lock:
            self.stopping = True
            if self.process is not None and self.process.returncode is None:
                try:
                    self.process.terminate()
                except ProcessLookupError:
                    pass
            if self.task is not None:
                try:
                    await asyncio.wait_for(asyncio.shield(self.task), timeout=4)
                except TimeoutError:
                    await self._terminate()
                    await self.task
            self.state = "idle"
            self.error = None
        return self.status()

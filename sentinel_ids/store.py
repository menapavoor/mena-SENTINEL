"""SQLite-backed detection service for a single local application worker."""

from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
import sqlite3

from fastapi.encoders import jsonable_encoder
import json

from .events import AuthenticationEvent, Event, NetworkEvent
from .settings import Settings


SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    generation INTEGER NOT NULL,
    payload TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    sequence INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    disposition TEXT NOT NULL CHECK (disposition IN ('processed', 'late')),
    generation INTEGER NOT NULL,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_replay ON events(generation, disposition, sequence);
CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    detected_at TEXT NOT NULL,
    status TEXT NOT NULL,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS alerts_detected ON alerts(detected_at);
CREATE TABLE IF NOT EXISTS evaluation_report (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    payload TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS risk_scores (
    sequence INTEGER PRIMARY KEY,
    source_ip TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS risk_source ON risk_scores(source_ip, sequence);
"""


class EventConflict(ValueError):
    """An event ID was reused with a different payload."""


def encode(value) -> str:
    return json.dumps(jsonable_encoder(value), sort_keys=True, separators=(",", ":"))


class Store:
    def __init__(self, path: str | Path):
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.executescript(SCHEMA)
            with self.db:
                self.db.execute(
                    "INSERT OR IGNORE INTO settings VALUES (1, 1, ?)",
                    (Settings().model_dump_json(),),
                )
            self._restore()
        except Exception:
            self.db.close()
            raise

    def close(self) -> None:
        self.db.close()

    def _restore(self) -> None:
        row = self.db.execute("SELECT generation, payload FROM settings WHERE id = 1").fetchone()
        self.generation = row["generation"]
        self.settings = Settings.model_validate_json(row["payload"])
        self.engine = self.settings.engine()
        row = self.db.execute(
            "SELECT timestamp FROM events WHERE disposition = 'processed' ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        self.watermark = datetime.fromisoformat(row["timestamp"]) if row else None
        rows = self.db.execute(
            """SELECT payload FROM events
               WHERE generation = ? AND disposition = 'processed' ORDER BY sequence""",
            (self.generation,),
        )
        for row in rows:
            payload = json.loads(row["payload"])
            payload["timestamp"] = datetime.fromisoformat(payload["timestamp"])
            event_type = AuthenticationEvent if payload.get("event_type") == "authentication_failure" else NetworkEvent
            self.engine.ingest(event_type(**payload))

    def set_settings(self, settings: Settings) -> bool:
        if settings == self.settings:
            return False
        engine = settings.engine()
        with self.db:
            self.db.execute(
                "UPDATE settings SET generation = generation + 1, payload = ? WHERE id = 1",
                (settings.model_dump_json(),),
            )
        self.settings = settings
        self.engine = engine
        self.generation += 1
        return True

    def ingest(self, events: tuple[Event, ...]) -> dict:
        results = []
        changed_alerts = {}
        try:
            with self.db:
                self.db.execute("BEGIN IMMEDIATE")
                # Sort within a submission while retaining request order in the response.
                for index, event in sorted(enumerate(events), key=lambda item: item[1].timestamp):
                    outcome = self._ingest_one(event, changed_alerts)
                    results.append((index, {"event_id": event.event_id, "disposition": outcome}))
        except Exception:
            self._restore()
            raise
        return {
            "events": [result for _, result in sorted(results)],
            "alerts": list(changed_alerts.values()),
        }

    def _ingest_one(self, event: Event, changed_alerts: dict) -> str:
        payload = encode(event)
        existing = self.db.execute(
            "SELECT payload FROM events WHERE event_id = ?", (event.event_id,)
        ).fetchone()
        if existing:
            if json.loads(existing["payload"]) != json.loads(payload):
                raise EventConflict(f"event ID already used with different data: {event.event_id}")
            return "duplicate"
        late = self.watermark is not None and event.timestamp < self.watermark
        disposition = "late" if late else "processed"
        self.db.execute(
            """INSERT INTO events(event_id, timestamp, disposition, generation, payload)
               VALUES (?, ?, ?, ?, ?)""",
            (event.event_id, event.timestamp.isoformat(), disposition, self.generation, payload),
        )
        if late:
            return disposition

        self.engine.ingest(event)
        self.watermark = event.timestamp
        for alert in self.engine.alert_updates:
            row = self.db.execute(
                """INSERT INTO alerts VALUES (?, ?, ?, ?)
                   ON CONFLICT(alert_id) DO UPDATE SET payload = excluded.payload
                   RETURNING status""",
                (alert.alert_id, alert.detected_at.isoformat(), alert.status, encode(alert)),
            ).fetchone()
            changed_alerts[alert.alert_id] = {**jsonable_encoder(alert), "status": row["status"]}
        self.db.executemany(
            "INSERT INTO risk_scores(source_ip, timestamp, payload) VALUES (?, ?, ?)",
            ((source, at.isoformat(), encode(risk))
             for source, at, risk in self.engine.risk_updates),
        )
        return disposition

    def alerts(self, limit: int, offset: int, status: str | None = None) -> list[dict]:
        return [
            self._alert(row)
            for row in self.db.execute(
                """SELECT payload, status FROM alerts
                   WHERE (? IS NULL OR status = ?)
                   ORDER BY detected_at DESC, rowid DESC LIMIT ? OFFSET ?""",
                (status, status, limit, offset),
            )
        ]

    def alert(self, alert_id: str) -> dict | None:
        row = self.db.execute(
            "SELECT payload, status FROM alerts WHERE alert_id = ?", (alert_id,)
        ).fetchone()
        return self._alert(row) if row else None

    @staticmethod
    def _alert(row: sqlite3.Row) -> dict:
        return {**json.loads(row["payload"]), "status": row["status"]}

    def set_alert_status(self, alert_id: str, status: str) -> dict | None:
        with self.db:
            row = self.db.execute(
                "UPDATE alerts SET status = ? WHERE alert_id = ? RETURNING payload, status",
                (status, alert_id),
            ).fetchone()
        return self._alert(row) if row else None

    def events(self, limit: int, offset: int) -> list[dict]:
        return [
            {**json.loads(row["payload"]), "disposition": row["disposition"]}
            for row in self.db.execute(
                """SELECT payload, disposition FROM events
                   WHERE json_extract(payload, '$.event_type') != 'authentication_failure'
                   ORDER BY sequence DESC LIMIT ? OFFSET ?""",
                (limit, offset),
            )
        ]

    def risk_scores(self, limit: int, offset: int) -> list[dict]:
        now = datetime.now(timezone.utc)
        return [
            self.risk(row["source_ip"], now)
            for row in self.db.execute(
                "SELECT DISTINCT source_ip FROM risk_scores ORDER BY source_ip LIMIT ? OFFSET ?",
                (limit, offset),
            )
        ]

    def risk(self, source: str, now: datetime | None = None) -> dict:
        now = now or datetime.now(timezone.utc)
        return {"source_ip": source, **asdict(self.engine.current_risk(source, now))}

    def risk_history(self, source: str, limit: int, offset: int) -> list[dict]:
        return [
            {"timestamp": row["timestamp"], **json.loads(row["payload"])}
            for row in self.db.execute(
                """SELECT timestamp, payload FROM risk_scores WHERE source_ip = ?
                   ORDER BY sequence DESC LIMIT ? OFFSET ?""",
                (source, limit, offset),
            )
        ]

    def statistics(self) -> dict:
        counts = dict(self.db.execute(
            "SELECT disposition, COUNT(*) FROM events GROUP BY disposition"
        ))
        return {
            "processed_events": counts.get("processed", 0),
            "late_events": counts.get("late", 0),
            "alerts": self.db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0],
            "scored_sources": self.db.execute(
                "SELECT COUNT(DISTINCT source_ip) FROM risk_scores"
            ).fetchone()[0],
            "watermark": self.watermark.isoformat() if self.watermark else None,
        }

    def evaluation(self) -> dict | None:
        row = self.db.execute("SELECT payload FROM evaluation_report WHERE id = 1").fetchone()
        return json.loads(row["payload"]) if row else None

    def save_evaluation(self, report: dict) -> None:
        with self.db:
            self.db.execute(
                """INSERT INTO evaluation_report VALUES (1, ?)
                   ON CONFLICT(id) DO UPDATE SET payload = excluded.payload""",
                (encode(report),),
            )

    def healthy(self) -> bool:
        return self.db.execute("SELECT 1").fetchone()[0] == 1

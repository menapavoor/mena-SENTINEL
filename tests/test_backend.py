from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from fastapi.encoders import jsonable_encoder
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from sentinel_ids.api import create_app
from sentinel_ids.settings import Settings
from sentinel_ids.simulation import DEFAULT_START, SCENARIOS, scenario
from sentinel_ids.store import EventConflict, Store


class BackendTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.database = Path(directory) / "ids.sqlite3"

    def client(self):
        return TestClient(create_app(self.database), base_url="http://localhost")

    def test_atomic_ingestion_duplicates_and_late_events(self):
        store = Store(self.database)
        try:
            first, second, third, fourth, *_ = scenario("normal")
            result = store.ingest((third, first))
            self.assertEqual([item["disposition"] for item in result["events"]],
                             ["processed", "processed"])
            result = store.ingest((first, second))
            self.assertEqual([item["disposition"] for item in result["events"]],
                             ["duplicate", "late"])
            with self.assertRaises(EventConflict):
                store.ingest((fourth, replace(third, timestamp=fourth.timestamp, packet_size=100)))
            self.assertEqual(store.statistics()["processed_events"], 2)
            self.assertEqual(store.statistics()["late_events"], 1)
            self.assertEqual(store.watermark, third.timestamp)
            self.assertEqual(store.ingest((fourth,))["events"][0]["disposition"], "processed")
        finally:
            store.close()

    def test_restart_preserves_alert_ids_status_scores_settings_and_cooldown(self):
        events = scenario("port_scan")
        with self.client() as client:
            settings = client.get("/api/settings").json()
            settings["cooldown_seconds"] = 20
            self.assertEqual(client.put("/api/settings", json=settings).json(), settings)
            result = client.post("/api/events/batch", json=jsonable_encoder(events[:10])).json()
            alert, = result["alerts"]
            alert_url = f"/api/alerts/{alert['alert_id']}"
            self.assertEqual(client.patch(alert_url + "/status",
                                          json={"status": "Acknowledged"}).status_code, 200)

        with self.client() as client:
            self.assertEqual(client.get("/api/settings").json(), settings)
            self.assertEqual(client.get(alert_url).json()["status"], "Acknowledged")
            result = client.post("/api/events/batch", json=jsonable_encoder(events[9:])).json()
            updated, = result["alerts"]
            self.assertEqual(updated["status"], "Acknowledged")
            self.assertEqual(updated["alert_id"], alert["alert_id"])
            self.assertEqual(updated["occurrence_count"], 3)
            self.assertEqual(result["events"][0]["disposition"], "duplicate")
            history = client.get(f"/api/risk-scores/{events[0].source_ip}").json()["history"]
            self.assertEqual([entry["score"] for entry in history], [50])
            self.assertEqual(client.get("/api/risk-scores").json()[0]["score"], 0)

    def test_configuration_change_starts_a_new_detection_generation(self):
        store = Store(self.database)
        try:
            events = scenario("port_scan")
            store.ingest(events[:9])
            updated = Settings(cooldown_seconds=15)
            self.assertTrue(store.set_settings(updated))
            self.assertEqual(store.ingest(events[9:])["alerts"], [])
        finally:
            store.close()
        store = Store(self.database)
        try:
            self.assertEqual(store.settings, updated)
            self.assertEqual(store.statistics()["processed_events"], len(events))
            self.assertEqual(store.alerts(10, 0), [])
        finally:
            store.close()

    def test_api_validation_and_pagination(self):
        with self.client() as client:
            self.assertEqual(client.get("/api/health").json(),
                             {"status": "ok", "database": "ok"})
            self.assertEqual(client.get("/openapi.json").status_code, 200)
            self.assertEqual(client.get("/api/alerts/no-such-alert").status_code, 404)
            event = jsonable_encoder(scenario("normal")[0])
            self.assertEqual(client.post("/api/events", json={**event, "source_ip": "bad"})
                             .status_code, 422)
            self.assertEqual(client.post("/api/events", json={**event, "source_port": None})
                             .status_code, 422)
            future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
            self.assertEqual(client.post("/api/events", json={**event, "timestamp": future})
                             .status_code, 422)
            self.assertEqual(client.post("/api/events/batch", json=[]).status_code, 422)
            self.assertEqual(client.put("/api/settings", json={"severity_thresholds": [80, 50, 90]})
                             .status_code, 422)
            self.assertEqual(client.post("/api/events", json=event).status_code, 200)
            self.assertEqual(client.post("/api/events", json={**event, "packet_size": 99})
                             .status_code, 409)
            self.assertEqual(len(client.get("/api/events?limit=1").json()), 1)
            self.assertEqual(client.get("/api/events?offset=1").json(), [])
            self.assertEqual(client.get("/api/events?limit=501").status_code, 422)

    def test_simulation_outcomes_and_risk_correlation(self):
        now = datetime.now(timezone.utc) - timedelta(seconds=10)
        with self.client() as client:
            self.assertEqual(client.get("/api/simulation/scenarios").json(), list(SCENARIOS))
            for index, (name, detections) in enumerate((
                ("normal", set()), ("port_scan", {"port_scan"}),
                ("connection_rate", {"connection_rate"}),
                ("combined", {"port_scan", "connection_rate"}),
            )):
                start = now + timedelta(seconds=index * 6)
                self.assertEqual(scenario(name, start), scenario(name, start))
                reply = client.post(f"/api/simulation/start/{name}", params={"start": start.isoformat()})
                self.assertEqual(reply.status_code, 200, reply.text)
                alerts = reply.json()["alerts"]
                self.assertEqual({alert["detection_type"] for alert in alerts}, detections)
            self.assertEqual({alert["risk"]["score"] for alert in alerts}, {80})
            self.assertEqual(client.get("/api/statistics").json()["alerts"], 4)

    def test_websocket_snapshot_and_committed_alert_update(self):
        with self.client() as client, client.websocket_connect("ws://localhost/ws/live") as socket:
            self.assertEqual(socket.receive_json()["type"], "snapshot")
            reply = client.post("/api/simulation/start/port_scan",
                                params={"start": DEFAULT_START.isoformat()})
            self.assertEqual(reply.status_code, 200, reply.text)
            message = socket.receive_json()
            self.assertEqual(message["type"], "update")
            self.assertEqual(message["alerts"], reply.json()["alerts"])
            self.assertEqual(message["statistics"]["processed_events"], 12)
            self.assertEqual(client.get("/api/alerts").json(), message["alerts"])

    def test_websocket_rejects_foreign_origin(self):
        with self.client() as client, self.assertRaises(WebSocketDisconnect) as rejected:
            with client.websocket_connect("ws://localhost/ws/live",
                                          headers={"origin": "http://example.invalid"}):
                self.fail("foreign origin connected")
        self.assertEqual(rejected.exception.code, 1008)

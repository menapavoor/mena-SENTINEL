import csv
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from fastapi.testclient import TestClient

from sentinel_ids.api import create_app
from sentinel_ids.evaluation import SEEDS, dataset, summarize


class EvaluationTests(unittest.TestCase):
    def test_confusion_matrix_rates_and_latency(self):
        results = summarize([(True, 200), (True, 400), (True, None),
                             (False, 500), (False, None), (False, None)])
        self.assertEqual([results[key] for key in ("tp", "tn", "fp", "fn")], [2, 2, 1, 1])
        for key in ("accuracy", "precision", "recall", "f1"):
            self.assertAlmostEqual(results[key], 2 / 3)
        self.assertAlmostEqual(results["false_positive_rate"], 1 / 3)
        self.assertEqual(results["mean_detection_latency_ms"], 300)
        self.assertIsNone(summarize([(False, None)])["precision"])

    def test_datasets_are_reproducible_and_disjoint(self):
        tuning = dataset(SEEDS["tuning"])
        self.assertEqual(tuning, dataset(SEEDS["tuning"]))
        held_out = dataset(SEEDS["evaluation"])
        for split in (tuning, held_out):
            self.assertEqual(sum(trace.suspicious for trace in split), 36)
            self.assertEqual(len(split), 72)
        self.assertFalse({record.event_id for trace in tuning for record in trace.events}
                         & {record.event_id for trace in held_out for record in trace.events})

    def test_real_api_benchmark_exports_and_persistence(self):
        with TemporaryDirectory() as directory:
            db = Path(directory) / "evaluation.sqlite3"
            with TestClient(create_app(db), base_url="http://localhost") as client:
                self.assertIsNone(client.get("/api/evaluation/results").json())
                self.assertEqual(client.get("/api/evaluation/export/json").status_code, 404)
                response = client.post("/api/evaluation/run")
                self.assertEqual(response.status_code, 200, response.text)
                report = response.json()
                self.assertEqual(len(report["configurations"]), 3)
                for config in report["configurations"]:
                    for split in SEEDS:
                        metrics = config[split]
                        self.assertEqual(sum(metrics[key] for key in ("tp", "tn", "fp", "fn")), 72)
                        self.assertGreater(metrics["throughput_events_per_second"], 0)
                        self.assertGreater(metrics["cpu_seconds"], 0)
                        self.assertGreater(metrics["peak_python_bytes"], 0)
                self.assertGreater(report["process_peak_rss_bytes"], 0)
                self.assertEqual(client.get("/api/evaluation/export/json").json(), report)
                exported = client.get("/api/evaluation/export/csv")
                self.assertEqual(len(list(csv.DictReader(StringIO(exported.text)))), 6)
                self.assertIn("attachment", exported.headers["Content-Disposition"])
                self.assertEqual(client.get("/api/statistics").json()["processed_events"], 0)
            with TestClient(create_app(db), base_url="http://localhost") as client:
                self.assertEqual(client.get("/api/evaluation/results").json(), report)


class IntegrationTests(unittest.TestCase):
    def test_member1_documented_samples_retry_and_schema(self):
        sample = Path(__file__).resolve().parents[1] / "docs" / "member1-events.json"
        batch = json.loads(sample.read_text())
        with TestClient(create_app(":memory:"), base_url="http://localhost") as client:
            for expected in ("processed", "duplicate"):
                response = client.post("/api/events/batch", json=batch)
                self.assertEqual(response.status_code, 200, response.text)
                self.assertEqual([event["disposition"] for event in response.json()["events"]],
                                 [expected] * 3)
            self.assertEqual(client.post("/api/events", json={**batch[0], "payload": "test"}).status_code, 422)

    def test_member3_recommendation_and_inert_receiver(self):
        with TestClient(create_app(":memory:"), base_url="http://localhost") as client:
            alerts = client.post("/api/simulation/start/combined").json()["alerts"]
            alert = max(alerts, key=lambda item: item["risk"]["score"])
            path = f"/api/alerts/{alert['alert_id']}/recommendation"
            recommended = client.get(path).json()
            self.assertEqual(recommended["alert_id"], alert["alert_id"])
            self.assertEqual(recommended["source_ip"], alert["source_ip"])
            self.assertEqual(recommended["evidence"], alert["evidence"])
            self.assertEqual(recommended["risk_score"], 80)
            self.assertEqual(recommended["suggested_duration_seconds"], 1800)
            self.assertTrue(recommended["simulation_only"])
            self.assertIs(recommended["policy_validation_required"], True)
            uri = "/api/integration/firewall/mock"
            mock = client.post(uri, json=recommended).json()
            self.assertFalse(mock["applied"])
            self.assertEqual(mock["recommendation"], recommended)
            self.assertEqual(client.post(uri, json={**recommended, "policy_validation_required": False}).status_code, 422)
            client.patch(f"/api/alerts/{alert['alert_id']}/status", json={"status": "Resolved"})
            self.assertEqual(client.get(path).json()["suggested_duration_seconds"], 0)

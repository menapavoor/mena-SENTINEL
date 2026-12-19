from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from tempfile import TemporaryDirectory
from pathlib import Path
import sys
import time
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6, IPv6ExtHdrHopByHop
from scapy.packet import Raw

from sentinel_ids.api import create_app
from sentinel_ids.capture import normalize
from sentinel_ids.collectors import parse_journal
from sentinel_ids.engine import AUTH_FAILURE, CONNECTION_RATE, Engine, Rule
from sentinel_ids.events import AuthenticationEvent, NetworkEvent
from sentinel_ids.store import Store

START = datetime(2026, 1, 1, tzinfo=timezone.utc)
SOURCE = "192.0.2.10"


def normalized_event(packet):
    data = normalize(packet, "lo")
    return NetworkEvent(**{**data, "timestamp": datetime.fromisoformat(data["timestamp"])})


def auth(index, seconds=0, source=SOURCE):
    return AuthenticationEvent(f"auth-{index}", START + timedelta(seconds=seconds), source)


class PacketTests(unittest.TestCase):
    def test_metadata_and_syn_classification(self):
        for flags, event_type in (("S", "connection_attempt"), ("SEC", "connection_attempt"),
                                  ("SA", "packet"), ("A", "packet"), ("FS", "packet")):
            packet = IP(src=SOURCE, dst="198.51.100.10") / TCP(sport=59999, dport=8080, flags=flags) / Raw(b"discard-me")
            value = normalize(packet, "lo")
            self.assertEqual(value["event_type"], event_type)
            self.assertEqual(value["source_port"], 59999)
            self.assertEqual(value["destination_port"], 8080)
            self.assertEqual(value["packet_size"], len(packet))
            self.assertEqual(value["tcp_flags"], flags)
            self.assertNotIn("discard-me", json.dumps(value))

    def test_udp_icmp_ipv6_and_fragments(self):
        icmp = IP(src=SOURCE, dst="198.51.100.10") / ICMP(type=3) / IP() / TCP(flags="S")
        self.assertEqual(normalized_event(icmp).protocol, "ICMP")
        udp = normalized_event(IP() / UDP(sport=12345, dport=53))
        self.assertEqual((udp.protocol, udp.event_type, udp.destination_port), ("UDP", "packet", 53))
        icmp6 = normalized_event(IPv6(src="::1", dst="::1") / ICMPv6EchoRequest())
        self.assertEqual(icmp6.protocol, "ICMPV6")
        ipv6 = normalized_event(IPv6(src="::1", dst="::1") / IPv6ExtHdrHopByHop() / TCP(flags="S"))
        self.assertEqual(ipv6.event_type, "connection_attempt")
        self.assertIsNone(normalize(IP(frag=1) / TCP(flags="S"), "lo"))

    def test_captured_syn_retransmissions_do_not_inflate_rate(self):
        engine = Engine(connection_rate=Rule(timedelta(seconds=10), 2, 30))
        packet = IP(src=SOURCE, dst="198.51.100.10") / TCP(sport=40000, dport=8080, flags="S")
        first = normalized_event(packet)
        repeat = replace(normalized_event(packet), timestamp=first.timestamp + timedelta(seconds=1))
        self.assertFalse(engine.ingest(first))
        self.assertFalse(engine.ingest(first))
        self.assertFalse(engine.ingest(repeat))
        independent = replace(repeat, event_id="independent", source_port=40001)
        self.assertEqual(engine.ingest(independent)[0].detection_type, CONNECTION_RATE)


class AuthenticationTests(unittest.TestCase):
    def test_authentication_threshold_expiry_and_correlation(self):
        engine = Engine(connection_rate=Rule(timedelta(seconds=10), 1, 30))
        network = NetworkEvent("tcp", START, SOURCE, "198.51.100.10", source_port=12345, destination_port=22)
        self.assertEqual(engine.ingest(network)[0].risk.score, 30)
        for index in range(4):
            self.assertFalse(engine.ingest(auth(index)))
        self.assertFalse(engine.ingest(auth(3)))
        self.assertFalse(engine.ingest(auth(10, source="192.0.2.11")))
        alert, = engine.ingest(auth(4))
        self.assertEqual((alert.detection_type, alert.risk.score), (AUTH_FAILURE, 70))
        self.assertEqual(alert.evidence.count, 5)
        self.assertEqual(engine.risk(SOURCE, START + timedelta(seconds=10)).score, 40)
        self.assertEqual(engine.risk(SOURCE, START + timedelta(seconds=60)).score, 0)
        self.assertFalse(engine.ingest(auth(11, 60)))
        self.assertFalse(Engine(authentication=None).ingest(auth(0)))

    def test_journal_provenance_parsing_and_no_raw_log_storage(self):
        record = {"_SYSTEMD_UNIT": "ssh.service", "_COMM": "sshd-session",
                  "__CURSOR": "cursor", "__REALTIME_TIMESTAMP": "1767225600000000",
                  "MESSAGE": f"Failed password for invalid user example from {SOURCE} port 12345 ssh2"}
        event = parse_journal(record)
        self.assertEqual((event.source_ip, event.event_source), (SOURCE, "journald:sshd"))
        self.assertEqual(event, parse_journal(record))
        self.assertNotIn("example", repr(event))
        self.assertIsNone(parse_journal({**record, "_SYSTEMD_UNIT": "other.service"}))
        self.assertIsNone(parse_journal({**record, "MESSAGE": "Accepted password"}))

    def test_authentication_survives_restart_and_network_shape_is_preserved(self):
        with TemporaryDirectory() as directory:
            file = Path(directory) / "test.sqlite3"
            store = Store(file)
            store.ingest(tuple(auth(index) for index in range(4)))
            store.close()
            store = Store(file)
            try:
                result = store.ingest((auth(4), auth(4)))
                self.assertEqual(result["alerts"][0]["risk"]["score"], 40)
                self.assertEqual(result["events"][1]["disposition"], "duplicate")
                self.assertEqual(store.events(20, 0), [])
            finally:
                store.close()


class CollectorTests(unittest.TestCase):
    def client(self):
        return TestClient(create_app(":memory:"), base_url="http://localhost")

    def test_capture_lifecycle_and_metadata_ingestion(self):
        event = normalize(IP(src=SOURCE, dst="198.51.100.10") / TCP(sport=42000, dport=22, flags="S"), "lo")
        script = (f"print({json.dumps({'ready': True})!r}, flush=True); "
                  f"print({json.dumps(event)!r}, flush=True); import time; time.sleep(30)")
        with patch("sentinel_ids.api.capture_command", return_value=(sys.executable, "-c", script)):
            with self.client() as client:
                self.assertIn("lo", client.get("/api/interfaces").json())
                self.assertEqual(client.post("/api/monitor/start", json={"interface": "unavailable"}).status_code, 422)
                reply = client.post("/api/monitor/start", json={"interface": "lo"})
                self.assertEqual(reply.json()["state"], "running")
                for _ in range(50):
                    rows = client.get("/api/events").json()
                    if rows:
                        break
                    time.sleep(0.02)
                self.assertEqual(rows[0]["capture_mode"], "live")
                self.assertEqual(client.post("/api/monitor/stop").json()["state"], "idle")
                self.assertEqual(client.get("/api/monitor/status").json()["records"], 1)

    def test_capture_permission_diagnostic_and_unavailable_journal(self):
        denial = {"error": "Raw packet access denied.", "permission": True}
        command = (sys.executable, "-c", f"print({json.dumps(denial)!r}, flush=True)")
        with patch("sentinel_ids.api.capture_command", return_value=command), patch(
            "sentinel_ids.api.journal_availability", return_value=(None, "Journal unavailable.")
        ):
            with self.client() as client:
                self.assertEqual(client.post("/api/monitor/start", json={"interface": "lo"}).status_code, 403)
                self.assertEqual(client.get("/api/monitor/status").json()["state"], "permission_denied")
                self.assertEqual(client.post("/api/authentication/start",
                                             headers={"origin": "http://example.invalid"}).status_code, 403)
                self.assertFalse(client.get("/api/authentication/status").json()["journal_available"])
                self.assertEqual(client.post("/api/authentication/start").status_code, 503)

    def test_synthetic_authentication_endpoint(self):
        batch = [{"event_id": event.event_id, "timestamp": event.timestamp.isoformat(), "source_ip": event.source_ip}
                 for event in (auth(index) for index in range(5))]
        with self.client() as client:
            reply = client.post("/api/authentication/synthetic", json=batch)
            self.assertEqual(reply.status_code, 200)
            self.assertEqual(reply.json()["alerts"][0]["data_source"], "simulation:authentication")
            self.assertEqual(client.post("/api/authentication/synthetic",
                                         json=[{**batch[0], "password": "example"}]).status_code, 422)

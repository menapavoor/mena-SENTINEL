from dataclasses import replace
from datetime import datetime, timedelta, timezone
import unittest

from sentinel_ids.engine import CONNECTION_RATE, PORT_SCAN, Engine, Rule
from sentinel_ids.events import NetworkEvent


START = datetime(2026, 11, 27, tzinfo=timezone.utc)


def seconds(value):
    return timedelta(seconds=value)


def attempt(index, *, time=0, port=443, destination="192.0.2.2",
            source="192.0.2.1", source_port=None):
    return NetworkEvent(
        str(index), START + seconds(time), source, destination,
        source_port=40000 + index if source_port is None else source_port,
        destination_port=port, tcp_flags="S", event_source="synthetic",
        capture_mode="simulation",
    )


class EngineTests(unittest.TestCase):
    def test_default_thresholds_and_correlation(self):
        engine = Engine()
        for index in range(9):
            self.assertEqual(engine.ingest(attempt(index, port=100 + index)), ())
        scan, = engine.ingest(attempt(9, port=109))
        self.assertEqual(scan.detection_type, PORT_SCAN)
        self.assertEqual(scan.evidence.destination_ports, tuple(range(100, 110)))
        self.assertEqual(scan.risk.score, 50)
        for index in range(10, 49):
            self.assertEqual(engine.ingest(attempt(index)), ())
        rate, = engine.ingest(attempt(49, destination="192.0.2.3"))
        self.assertEqual(rate.detection_type, CONNECTION_RATE)
        self.assertEqual(rate.evidence.count, 50)
        self.assertEqual(rate.evidence.connections_per_second, 5)
        self.assertEqual(rate.evidence.destination_hosts, ("192.0.2.2", "192.0.2.3"))
        self.assertEqual(rate.risk.score, 80)
        self.assertEqual(rate.risk.severity, "Critical")
        self.assertEqual(engine.risk(scan.source_ip, START + seconds(10)).score, 0)
        self.assertEqual([risk.score for _, risk in engine.risk_history(scan.source_ip)],
                         [50, 80, 0])

    def test_window_boundary_source_destination_and_unique_ports(self):
        engine = Engine(port_scan=Rule(seconds(10), 2, 50))
        for event in (
            attempt(0, port=80),
            attempt(1, time=1, port=80),
            attempt(2, time=1, port=81, destination="192.0.2.3"),
            attempt(3, time=1, port=81, source="192.0.2.4"),
            attempt(4, time=11, port=81),
        ):
            self.assertEqual(engine.ingest(event), ())
        scan, = engine.ingest(attempt(5, time=11, port=82))
        self.assertEqual(scan.evidence.destination_ports, (81, 82))

    def test_duplicate_ids_retransmissions_and_non_attempt_packets(self):
        engine = Engine(connection_rate=Rule(seconds(10), 2, 30))
        first = attempt(0)
        for event in (
            first, first,
            attempt(1, time=1, source_port=first.source_port),
            replace(attempt(2, time=1), event_type="packet"),
            replace(attempt(3, time=1), tcp_flags="SA"),
            replace(attempt(5, time=1), tcp_flags="FS"),
            replace(attempt(6, time=1), tcp_flags="SR"),
        ):
            self.assertEqual(engine.ingest(event), ())
        rate, = engine.ingest(attempt(4, time=3, source_port=first.source_port))
        self.assertEqual(rate.evidence.count, 2)

    def test_cooldown_aggregates_then_opens_a_new_alert(self):
        rule = Rule(seconds(10), 1, 50)
        engine = Engine(port_scan=rule, cooldown=seconds(5))
        first, = engine.ingest(attempt(0))
        self.assertEqual(engine.ingest(attempt(1, time=1)), ())
        self.assertEqual(engine.alerts[0].alert_id, first.alert_id)
        self.assertEqual(engine.alerts[0].occurrence_count, 2)
        second, = engine.ingest(attempt(2, time=6))
        self.assertNotEqual(second.alert_id, first.alert_id)

    def test_cooldown_preserves_alert_source_mode(self):
        engine = Engine(port_scan=Rule(seconds(10), 1, 50))
        first, = engine.ingest(replace(attempt(0), event_source="simulation:port_scan"))
        second, = engine.ingest(replace(attempt(1, time=1), capture_mode="live", event_source="scapy:lo"))
        self.assertNotEqual(first.alert_id, second.alert_id)
        self.assertEqual([alert.data_source for alert in engine.alerts], ["simulation:port_scan", "scapy:lo"])

    def test_cap_and_different_risk_expiration_times(self):
        engine = Engine(port_scan=Rule(seconds(10), 1, 70),
                        connection_rate=Rule(seconds(5), 1, 60))
        first, second = engine.ingest(attempt(0))
        self.assertEqual(first.risk.score, 100)
        self.assertEqual(first.risk, second.risk)
        self.assertEqual(engine.risk(first.source_ip, START + seconds(5)).score, 70)
        self.assertEqual(engine.risk(first.source_ip, START + seconds(10)).score, 0)

    def test_event_and_configuration_validation(self):
        for invalid in (
            {"source_ip": "invalid"}, {"destination_port": 65536},
            {"source_port": True}, {"timestamp": START.replace(tzinfo=None)},
            {"protocol": "unsupported"}, {"packet_size": -1},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                replace(attempt(0), **invalid)
        with self.assertRaises(ValueError):
            Rule(seconds(0), 1, 50)
        with self.assertRaises(ValueError):
            Engine(severity_thresholds=(60, 30, 80))
        engine = Engine()
        engine.ingest(attempt(0, time=2))
        with self.assertRaises(ValueError):
            engine.ingest(attempt(1, time=1))

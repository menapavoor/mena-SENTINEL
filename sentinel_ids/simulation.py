"""Deterministic synthetic records. No sockets or packet generation."""

from datetime import datetime, timedelta, timezone
from uuid import NAMESPACE_URL, uuid5

from .events import NetworkEvent, utc_timestamp

SCENARIOS = ("normal", "port_scan", "connection_rate", "combined")
DEFAULT_START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def scenario(name: str, start: datetime = DEFAULT_START) -> tuple[NetworkEvent, ...]:
    if name not in SCENARIOS:
        raise ValueError("unknown scenario")
    start = utc_timestamp(start)
    ports = {
        "normal": [443] * 8,
        "port_scan": list(range(8000, 8012)),
        "connection_rate": [443] * 55,
        "combined": list(range(8000, 8012)) + [443] * 43,
    }[name]
    return tuple(
        NetworkEvent(
            event_id=str(uuid5(NAMESPACE_URL, f"sentinel:simulation:{name}:{start.isoformat()}:{index}")),
            timestamp=start + timedelta(milliseconds=100 * index),
            source_ip=f"192.0.2.{10 + SCENARIOS.index(name)}",
            destination_ip="198.51.100.10",
            source_port=40000 + index,
            destination_port=port,
            tcp_flags="S",
            event_source=f"simulation:{name}",
            capture_mode="simulation",
        )
        for index, port in enumerate(ports)
    )

"""Validated input records supplied by an upstream event producer."""

from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_address


def utc_timestamp(value: datetime) -> datetime:
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValueError("timestamp must be a timezone-aware datetime")
    return value.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True)
class NetworkEvent:
    event_id: str
    timestamp: datetime
    source_ip: str
    destination_ip: str
    protocol: str = "TCP"
    source_port: int | None = None
    destination_port: int | None = None
    packet_size: int = 0
    tcp_flags: str | None = None
    event_type: str = "connection_attempt"
    interface: str | None = None
    event_source: str = "unknown"
    capture_mode: str = "integration"

    def __post_init__(self) -> None:
        for value in (self.event_id, self.event_source, self.capture_mode):
            if not isinstance(value, str) or not value.strip():
                raise ValueError("event ID, source and capture mode must be nonempty")
        object.__setattr__(self, "timestamp", utc_timestamp(self.timestamp))
        for field in ("source_ip", "destination_ip"):
            value = getattr(self, field)
            if not isinstance(value, str):
                raise ValueError(f"{field} must be an IP address string")
            object.__setattr__(self, field, str(ip_address(value)))
        if self.protocol not in {"TCP", "UDP", "ICMP", "ICMPV6"}:
            raise ValueError("unsupported protocol")
        if self.event_type not in {"connection_attempt", "packet"}:
            raise ValueError("unsupported event type")
        for port in (self.source_port, self.destination_port):
            if port is not None and (type(port) is not int or not 0 <= port <= 65535):
                raise ValueError("port must be an integer from 0 to 65535")
        if self.event_type == "connection_attempt" and (
            self.protocol not in {"TCP", "UDP"}
            or self.source_port is None or self.destination_port is None
        ):
            raise ValueError("connection attempts require TCP or UDP and both ports")
        if type(self.packet_size) is not int or self.packet_size < 0:
            raise ValueError("packet size must be a nonnegative integer")
        if self.tcp_flags is not None and (
            self.protocol != "TCP" or not isinstance(self.tcp_flags, str)
        ):
            raise ValueError("TCP flags require a TCP event and a string")


@dataclass(frozen=True, slots=True)
class AuthenticationEvent:
    event_id: str
    timestamp: datetime
    source_ip: str
    event_source: str = "simulation:authentication"
    capture_mode: str = "simulation"
    event_type: str = "authentication_failure"

    def __post_init__(self) -> None:
        if not self.event_id.strip() or self.event_type != "authentication_failure":
            raise ValueError("invalid authentication failure record")
        if (self.event_source, self.capture_mode) not in {
            ("simulation:authentication", "simulation"), ("journald:sshd", "live"),
        }:
            raise ValueError("unsupported authentication source")
        object.__setattr__(self, "timestamp", utc_timestamp(self.timestamp))
        object.__setattr__(self, "source_ip", str(ip_address(self.source_ip)))


Event = NetworkEvent | AuthenticationEvent

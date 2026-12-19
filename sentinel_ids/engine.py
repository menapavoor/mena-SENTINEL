"""In-memory sliding windows, risk correlation, and alert generation."""

from collections import Counter, deque
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from heapq import heappop, heappush
from uuid import NAMESPACE_URL, uuid5

from .events import AuthenticationEvent, Event, utc_timestamp

AUTH_FAILURE = "authentication_failure"
PORT_SCAN = "port_scan"
CONNECTION_RATE = "connection_rate"


@dataclass(frozen=True, slots=True)
class Rule:
    window: timedelta
    threshold: int
    weight: int

    def __post_init__(self) -> None:
        if not isinstance(self.window, timedelta) or self.window <= timedelta(0):
            raise ValueError("window must be a positive duration")
        if type(self.threshold) is not int or self.threshold < 1:
            raise ValueError("threshold must be a positive integer")
        if type(self.weight) is not int or not 0 <= self.weight <= 100:
            raise ValueError("weight must be an integer from 0 to 100")


@dataclass(frozen=True, slots=True)
class Risk:
    score: int
    severity: str
    contributions: tuple[tuple[str, int], ...]


@dataclass(frozen=True, slots=True)
class Evidence:
    count: int
    threshold: int
    window: timedelta
    first_seen: datetime
    latest_seen: datetime
    destination_ports: tuple[int, ...] = ()
    destination_hosts: tuple[str, ...] = ()
    connections_per_second: float | None = None


@dataclass(frozen=True, slots=True)
class Alert:
    alert_id: str
    detection_type: str
    source_ip: str
    destination_ip: str | None
    detected_at: datetime
    risk: Risk
    description: str
    evidence: Evidence
    recommended_response: str
    status: str
    first_seen: datetime
    last_seen: datetime
    occurrence_count: int
    data_source: str


@dataclass
class _Bucket:
    events: deque[tuple[datetime, int | str]] = field(default_factory=deque)
    values: Counter = field(default_factory=Counter)


class _Window:
    def __init__(self, rule: Rule):
        self.rule = rule
        self.buckets = {}
        self.timeline = deque()

    def expire(self, now: datetime) -> None:
        cutoff = now - self.rule.window
        while self.timeline and self.timeline[0][0] <= cutoff:
            _, key = self.timeline.popleft()
            bucket = self.buckets[key]
            _, value = bucket.events.popleft()
            bucket.values[value] -= 1
            if bucket.values[value] == 0:
                del bucket.values[value]
            if not bucket.events:
                del self.buckets[key]

    def add(self, now: datetime, key: tuple[str, ...], value: int | str) -> _Bucket:
        bucket = self.buckets.get(key)
        if bucket is None:
            bucket = self.buckets[key] = _Bucket()
        bucket.events.append((now, value))
        bucket.values[value] += 1
        self.timeline.append((now, key))
        return bucket


class Engine:
    """Process records in nondecreasing event-time order, including during replay.

    Producers should reuse event IDs when redelivering records. TCP attempts with
    the same four-tuple inside the retransmission interval count once.
    """

    def __init__(
        self,
        port_scan: Rule = Rule(timedelta(seconds=10), 10, 50),
        connection_rate: Rule = Rule(timedelta(seconds=10), 50, 30),
        cooldown: timedelta = timedelta(seconds=30),
        severity_thresholds: tuple[int, int, int] = (30, 60, 80),
        retransmission_interval: timedelta = timedelta(seconds=3),
        authentication: Rule | None = Rule(timedelta(seconds=60), 5, 40),
    ):
        if any(not isinstance(d, timedelta) or d < timedelta(0)
               for d in (cooldown, retransmission_interval)):
            raise ValueError("cooldown and retransmission interval must be nonnegative")
        if (len(severity_thresholds) != 3
            or any(type(n) is not int for n in severity_thresholds)
            or not 0 < severity_thresholds[0] < severity_thresholds[1]
            < severity_thresholds[2] <= 100):
            raise ValueError("severity thresholds must be increasing integers from 1 to 100")
        self.port_scan = _Window(port_scan)
        self.connection_rate = _Window(connection_rate)
        self.authentication = _Window(authentication) if authentication is not None else None
        self.cooldown = cooldown
        self.retransmission_interval = retransmission_interval
        self.severity_thresholds = tuple(severity_thresholds)
        self._retention = max(port_scan.window, connection_rate.window, cooldown,
                              retransmission_interval,
                              authentication.window if authentication else timedelta(0))
        self._clock = None
        self._seen_ids = set()
        self._id_timeline = deque()
        self._tcp_attempts = {}
        self._tcp_timeline = deque()
        self._active = {}
        self._expiry = []
        self._risk_history = {}
        self._alerts = {}
        self.alert_updates: list[Alert] = []
        self.risk_updates: list[tuple[str, datetime, Risk]] = []
        self._recent_alert = {}

    @property
    def alerts(self) -> tuple[Alert, ...]:
        return tuple(self._alerts.values())

    def risk_history(self, source_ip: str) -> tuple[tuple[datetime, Risk], ...]:
        return tuple(self._risk_history.get(source_ip, ()))

    def _score(self, source_ip: str, at: datetime | None = None) -> Risk:
        contributions = tuple(sorted(
            (kind, weight)
            for kind, (expires, weight) in self._active.get(source_ip, {}).items()
            if at is None or at < expires
        ))
        score = min(100, sum(weight for _, weight in contributions))
        level = sum(score >= threshold for threshold in self.severity_thresholds)
        return Risk(score, ("Low", "Medium", "High", "Critical")[level], contributions)

    def _record_risk(self, source: str, now: datetime) -> None:
        risk = self._score(source)
        history = self._risk_history.setdefault(source, [])
        if not history or history[-1][1] != risk:
            history.append((now, risk))
            self.risk_updates.append((source, now, risk))

    def _advance(self, now: datetime) -> None:
        if self._clock is not None and now < self._clock:
            raise ValueError("timestamps must be processed in nondecreasing order")
        self._clock = now
        for window in (self.port_scan, self.connection_rate):
            window.expire(now)
        if self.authentication is not None:
            self.authentication.expire(now)
        while self._id_timeline and self._id_timeline[0][0] <= now - self._retention:
            _, event_id = self._id_timeline.popleft()
            self._seen_ids.remove(event_id)
        while self._tcp_timeline and self._tcp_timeline[0][0] <= now - self.retransmission_interval:
            _, flow = self._tcp_timeline.popleft()
            del self._tcp_attempts[flow]
        while self._expiry and self._expiry[0][0] <= now:
            expires = self._expiry[0][0]
            changed = set()
            while self._expiry and self._expiry[0][0] == expires:
                _, source, kind = heappop(self._expiry)
                active = self._active.get(source, {})
                if kind in active and active[kind][0] == expires:
                    del active[kind]
                    if not active:
                        del self._active[source]
                    changed.add(source)
            for source in changed:
                self._record_risk(source, expires)

    def risk(self, source_ip: str, at: datetime) -> Risk:
        self._advance(utc_timestamp(at))
        return self._score(source_ip)

    def current_risk(self, source_ip: str, at: datetime) -> Risk:
        """Read risk expiry without moving the ingestion clock."""
        now = utc_timestamp(at)
        return self._score(source_ip, max(now, self._clock) if self._clock else now)

    def ingest(self, event: Event) -> tuple[Alert, ...]:
        self.alert_updates.clear()
        self.risk_updates.clear()
        if event.event_id in self._seen_ids:
            return ()
        now = event.timestamp
        self._advance(now)
        self._seen_ids.add(event.event_id)
        self._id_timeline.append((now, event.event_id))
        if isinstance(event, AuthenticationEvent):
            window = self.authentication
            if window is None:
                return ()
            rule = window.rule
            source = event.source_ip
            bucket = window.add(now, (source, event.capture_mode), event.event_source)
            count = len(bucket.events)
            if count < rule.threshold:
                return ()
            evidence = Evidence(count, rule.threshold, rule.window, bucket.events[0][0], now)
            return self._emit(event, [(AUTH_FAILURE, None, rule, evidence,
                                       "Repeated SSH authentication failures")])
        if event.event_type != "connection_attempt":
            return ()
        source, destination = event.source_ip, event.destination_ip
        if event.protocol == "TCP":
            if event.tcp_flags is not None and (
                "S" not in event.tcp_flags or any(flag in event.tcp_flags for flag in "AFR")
            ):
                return ()
            flow = (source, destination, event.source_port, event.destination_port)
            if flow in self._tcp_attempts:
                return ()
            self._tcp_attempts[flow] = now
            self._tcp_timeline.append((now, flow))

        detections = []
        ports = self.port_scan.add(now, (source, destination), event.destination_port)
        rule = self.port_scan.rule
        if len(ports.values) >= rule.threshold:
            evidence = Evidence(len(ports.values), rule.threshold, rule.window,
                                ports.events[0][0], now,
                                destination_ports=tuple(sorted(ports.values)))
            detections.append((PORT_SCAN, destination, rule, evidence,
                               "Connection attempts to multiple ports on one host"))

        attempts = self.connection_rate.add(now, (source,), destination)
        rule = self.connection_rate.rule
        count = len(attempts.events)
        if count >= rule.threshold:
            evidence = Evidence(count, rule.threshold, rule.window,
                                attempts.events[0][0], now,
                                destination_hosts=tuple(sorted(attempts.values)),
                                connections_per_second=count / rule.window.total_seconds())
            detections.append((CONNECTION_RATE, None, rule, evidence,
                               "Unusually frequent connection attempts"))

        return self._emit(event, detections)

    def _emit(
        self, event: Event, detections: list[tuple[str, str | None, Rule, Evidence, str]],
    ) -> tuple[Alert, ...]:
        now = event.timestamp
        source = event.source_ip
        for kind, _, rule, _, _ in detections:
            expires = now + rule.window
            self._active.setdefault(source, {})[kind] = (expires, rule.weight)
            heappush(self._expiry, (expires, source, kind))
        if detections:
            self._record_risk(source, now)
        risk = self._score(source)
        emitted = []
        for kind, destination, _, evidence, description in detections:
            key = (kind, source, destination, event.capture_mode)
            previous = self._alerts.get(self._recent_alert.get(key))
            if previous and now - previous.last_seen < self.cooldown:
                updated = replace(previous, last_seen=now, risk=risk, evidence=evidence,
                                  occurrence_count=previous.occurrence_count + 1)
                self._alerts[updated.alert_id] = updated
                self.alert_updates.append(updated)
                continue
            alert_id = str(uuid5(NAMESPACE_URL, f"sentinel:{kind}:{event.event_id}:{now.isoformat()}"))
            recommendation = ("Review the authorized SSH authentication records for this source."
                              if kind == AUTH_FAILURE else "Review the connection records for this source.")
            alert = Alert(alert_id, kind, source, destination, now, risk, description,
                          evidence, recommendation,
                          "New", evidence.first_seen, now, 1, event.event_source)
            self._alerts[alert.alert_id] = alert
            self._recent_alert[key] = alert.alert_id
            self.alert_updates.append(alert)
            emitted.append(alert)
        return tuple(emitted)

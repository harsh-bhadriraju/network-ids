"""Detection engine: signatures plus a simple traffic rate anomaly check."""
from __future__ import annotations

import math
from collections import defaultdict, deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from .pcap import Packet
from .rules import Rule


@dataclass(frozen=True)
class Alert:
    time: float
    kind: str  # signature or anomaly
    rule_id: int
    name: str
    severity: str
    src: str
    dst: str
    detail: str


class SignatureDetector:
    """Match rules. The same alert is not repeated during the quiet time."""

    def __init__(self, rules: list[Rule], quiet_seconds: float = 60) -> None:
        self.rules = rules
        self.quiet_seconds = quiet_seconds
        self._hits: defaultdict[tuple[int, str, str], deque[tuple[float, int | None]]] = defaultdict(deque)
        self._last_alert: dict[tuple[int, str, str], float] = {}
        self._longest = max([quiet_seconds, *(rule.seconds for rule in rules)])
        self._next_cleanup = -math.inf

    def _forget_old(self, now: float) -> None:
        """Drop expired state, so a flood of fake addresses cannot fill the memory forever."""
        if now < self._next_cleanup:
            return
        self._next_cleanup = now + 10
        for key in [k for k, hits in self._hits.items() if not hits or now - hits[-1][0] > self._longest]:
            del self._hits[key]
        for key in [k for k, time in self._last_alert.items() if now - time > self.quiet_seconds]:
            del self._last_alert[key]

    def check(self, packet: Packet) -> Iterator[Alert]:
        self._forget_old(packet.time)
        for rule in self.rules:
            if not rule.matches(packet):
                continue
            key = (rule.id, packet.src, packet.dst)
            hits = self._hits[key]
            hits.append((packet.time, packet.dport))
            while hits and packet.time - hits[0][0] > rule.seconds:
                hits.popleft()
            total = len({port for _, port in hits}) if rule.distinct_ports else len(hits)
            quiet = packet.time - self._last_alert.get(key, -math.inf) < self.quiet_seconds
            if total < rule.count or quiet:
                continue
            self._last_alert[key] = packet.time
            hits.clear()
            what = "ports" if rule.distinct_ports else "matching packets"
            detail = f"{total} {what} in {rule.seconds:g}s" if rule.count > 1 else f"port {packet.dport}"
            yield Alert(packet.time, "signature", rule.id, rule.name, rule.severity, packet.src, packet.dst, detail)


class RateAnomalyDetector:
    """Compare each source's packets per window with its own recent average.

    The average and spread are exponentially weighted. A window is unusual when
    it is `sigmas` deviations above average and holds at least `minimum` packets.
    """

    def __init__(self, window: float = 10, warmup: int = 5, sigmas: float = 4, minimum: int = 50) -> None:
        self.window, self.warmup, self.sigmas, self.minimum = window, warmup, sigmas, minimum
        self._current: int | None = None
        self._counts: defaultdict[str, int] = defaultdict(int)
        self._stats: dict[str, tuple[int, float, float]] = {}  # windows, mean, variance

    def check(self, packet: Packet) -> Iterator[Alert]:
        window = math.floor(packet.time / self.window)
        if self._current is None:
            self._current = window
        if window > self._current:
            yield from self.finish()
            # Silent windows count as zero, up to a limit that keeps long gaps cheap.
            for _ in range(min(window - self._current - 1, 20)):
                yield from self.finish()
            self._current = window
        if packet.src:
            self._counts[packet.src] += 1

    def finish(self) -> Iterator[Alert]:
        """Close the current window and judge every known source."""
        end = ((self._current or 0) + 1) * self.window
        for src in sorted(self._counts.keys() | self._stats.keys()):
            count = self._counts.get(src, 0)
            seen, mean, variance = self._stats.get(src, (0, float(count), 0.0))
            limit = mean + self.sigmas * max(math.sqrt(variance), 1.0)
            if seen >= self.warmup and count >= self.minimum and count > limit:
                yield Alert(end, "anomaly", 0, "Unusual traffic rate", "medium", src, "",
                            f"{count} packets in {self.window:g}s, usual is about {mean:.0f}")
                self._stats[src] = (seen + 1, mean, variance)  # do not learn from the spike
                continue
            if count == 0 and mean < 1:
                self._stats.pop(src, None)  # forget hosts that have gone quiet
                continue
            change = count - mean
            self._stats[src] = (seen + 1, mean + 0.2 * change, 0.8 * (variance + 0.2 * change * change))
        self._counts.clear()


def detect(packets: Iterable[Packet], rules: list[Rule]) -> Iterator[Alert]:
    signatures, anomalies = SignatureDetector(rules), RateAnomalyDetector()
    for packet in packets:
        yield from signatures.check(packet)
        yield from anomalies.check(packet)
    yield from anomalies.finish()

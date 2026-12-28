"""Load and check signature rules."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from .pcap import Packet

SEVERITIES = ("low", "medium", "high")


class RuleError(ValueError):
    """The rule file has a mistake in it."""


@dataclass(frozen=True)
class Rule:
    id: int
    name: str
    severity: str
    protocol: str
    dst_port: int | None = None
    flags: str | None = None
    content: bytes | None = None
    count: int = 1  # matching packets needed for an alert
    seconds: float = 0  # within this time
    distinct_ports: bool = False  # count different ports instead of packets

    def matches(self, packet: Packet) -> bool:
        return (
            packet.proto == self.protocol
            and (self.dst_port is None or packet.dport == self.dst_port)
            and (self.flags is None or packet.flags == self.flags)
            and (self.content is None or self.content in packet.payload.lower())
        )


def load_rules(path: str | Path) -> list[Rule]:
    try:
        entries = json.loads(Path(path).read_text(encoding="utf-8"))
    except ValueError as exc:
        raise RuleError(f"the rule file is not valid JSON: {exc}") from exc
    if not isinstance(entries, list) or not entries:
        raise RuleError("the rule file must contain a list of rules")
    rules = [_build(entry) for entry in entries]
    if len({rule.id for rule in rules}) != len(rules):
        raise RuleError("two rules have the same id")
    return rules


def _build(entry: object) -> Rule:
    if not isinstance(entry, dict):
        raise RuleError("every rule must be an object")
    data = dict(entry)
    label = f"rule {data.get('id', '?')}"
    try:
        if data.get("content") is not None:
            data["content"] = data["content"].lower().encode()
        rule = Rule(**data)
        valid = (
            rule.severity in SEVERITIES
            and rule.protocol in ("TCP", "UDP", "ICMP", "ARP")
            and rule.count >= 1
            and rule.seconds >= 0
        )
    except (TypeError, AttributeError) as exc:
        raise RuleError(f"{label}: {exc}") from exc
    if not valid:
        raise RuleError(f"{label}: check severity, protocol, count and seconds")
    if rule.count > 1 and rule.seconds == 0:
        raise RuleError(f"{label}: a count above 1 needs seconds")
    return rule

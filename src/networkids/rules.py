"""Load and check signature rules."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote_to_bytes

from .pcap import FLAG_NAMES, Packet

SEVERITIES = ("low", "medium", "high")
FIELD_TYPES: dict[str, tuple[type, ...]] = {
    "id": (int,), "name": (str,), "severity": (str,), "protocol": (str,), "dst_port": (int,), "flags": (str,),
    "content": (str,), "count": (int,), "seconds": (int, float), "distinct_ports": (bool,), "url_decode": (bool,),
}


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
    url_decode: bool = False  # undo URL encoding before looking for content

    def _text(self, payload: bytes) -> bytes:
        return decode_url(payload) if self.url_decode else payload.lower()

    def matches(self, packet: Packet) -> bool:
        return (
            packet.proto == self.protocol
            and (self.dst_port is None or packet.dport == self.dst_port)
            and (self.flags is None or packet.flags == self.flags)
            and (self.content is None or self.content in self._text(packet.payload))
        )


def decode_url(payload: bytes) -> bytes:
    """Undo URL encoding twice, because attackers sometimes encode twice."""
    text = payload.replace(b"+", b" ")
    for _ in range(2):
        text = unquote_to_bytes(text)
    return b" ".join(text.lower().split())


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
    for name, value in data.items():
        # type() instead of isinstance(), because True counts as an int in Python
        if name in FIELD_TYPES and type(value) not in FIELD_TYPES[name]:
            raise RuleError(f"{label}: {name} has the wrong type")
    if data.get("content") is not None:
        data["content"] = data["content"].lower().encode()
    if data.get("flags") is not None:
        if not data["flags"] or set(data["flags"]) - set(FLAG_NAMES):
            raise RuleError(f"{label}: flags may only contain {FLAG_NAMES}")
        # Store flags in the order the packet reader uses, so "AS" and "SA" are equal
        data["flags"] = "".join(flag for flag in FLAG_NAMES if flag in data["flags"])
    try:
        rule = Rule(**data)
    except TypeError as exc:
        raise RuleError(f"{label}: {exc}") from exc
    if rule.severity not in SEVERITIES or rule.protocol not in ("TCP", "UDP", "ICMP", "ARP"):
        raise RuleError(f"{label}: unknown severity or protocol")
    if rule.count < 1 or rule.seconds < 0 or rule.content == b"":
        raise RuleError(f"{label}: check count, seconds and content")
    if rule.dst_port is not None and not 0 <= rule.dst_port <= 65535:
        raise RuleError(f"{label}: dst_port must be between 0 and 65535")
    if rule.count > 1 and rule.seconds == 0:
        raise RuleError(f"{label}: a count above 1 needs seconds")
    return rule

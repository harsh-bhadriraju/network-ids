"""Command line interface."""
from __future__ import annotations

import argparse
import json
import logging
import sys
from collections import Counter
from dataclasses import asdict
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path

from .engine import Alert, detect
from .pcap import PcapError, read_pcap
from .rules import SEVERITIES, RuleError, load_rules


def open_log(path: Path) -> logging.Logger:
    """One JSON object per line. Files rotate at 1 MB and five old ones are kept."""
    logger = logging.getLogger("networkids.alerts")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    for old in list(logger.handlers):
        logger.removeHandler(old)
        old.close()
    handler = RotatingFileHandler(path, maxBytes=1_000_000, backupCount=5, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    return logger


def stamp(alert: Alert) -> str:
    return datetime.fromtimestamp(alert.time, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="networkids", description="Detect intrusions in a PCAP file")
    parser.add_argument("pcap", type=Path)
    parser.add_argument("-r", "--rules", type=Path, required=True, help="JSON rule file")
    parser.add_argument("-l", "--log", type=Path, help="append alerts to this JSON Lines file")
    parser.add_argument("--min-severity", choices=SEVERITIES, default="low")
    args = parser.parse_args(argv)
    counts: Counter[str] = Counter()
    try:
        rules = load_rules(args.rules)
        logger = open_log(args.log) if args.log else None
        for alert in detect(read_pcap(args.pcap), rules):
            if SEVERITIES.index(alert.severity) < SEVERITIES.index(args.min_severity):
                continue
            counts[alert.severity] += 1
            route = f"{alert.src} -> {alert.dst}" if alert.dst else alert.src
            print(f"{stamp(alert)} [{alert.severity.upper()}] {alert.name}: {route} ({alert.detail})")
            if logger:
                logger.info(json.dumps(asdict(alert) | {"time": stamp(alert)}))
    except (OSError, PcapError, RuleError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    by_severity = ", ".join(f"{counts[s]} {s}" for s in reversed(SEVERITIES) if counts[s])
    print(f"\n{sum(counts.values())} alert(s): {by_severity or 'none'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

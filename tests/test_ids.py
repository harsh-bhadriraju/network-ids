import contextlib
import io
import json
import logging
import tempfile
import unittest
from pathlib import Path

from networkids.cli import main
from networkids.engine import RateAnomalyDetector, SignatureDetector, detect
from networkids.pcap import Packet, read_pcap
from networkids.rules import Rule, RuleError, load_rules

ROOT = Path(__file__).parents[1]
SAMPLE, RULES = ROOT / "examples" / "sample.pcap", ROOT / "config" / "rules.json"


def packet(time=0.0, port=80, payload=b"", flags="S", src="a"):
    return Packet(time, 60, "TCP", src, "b", 5000, port, flags, payload)


class SampleTest(unittest.TestCase):
    def test_finds_exactly_the_planted_intrusions(self):
        names = sorted(alert.name for alert in detect(read_pcap(SAMPLE), load_rules(RULES)))
        self.assertEqual(names, ["Path traversal in HTTP request", "Repeated SSH connections",
                                 "SQL injection pattern in HTTP request", "SYN port scan", "Unusual traffic rate"])

    def test_log_is_json_lines(self):
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()):
            log = Path(folder) / "alerts.jsonl"
            self.assertEqual(main([str(SAMPLE), "-r", str(RULES), "-l", str(log), "--min-severity", "high"]), 0)
            alerts = [json.loads(line) for line in log.read_text().splitlines()]
            for handler in logging.getLogger("networkids.alerts").handlers:
                handler.close()
        self.assertEqual({alert["severity"] for alert in alerts}, {"high"})
        self.assertEqual(len(alerts), 3)


class SignatureTest(unittest.TestCase):
    def run_rule(self, rule, packets):
        detector = SignatureDetector([rule])
        return [alert for p in packets for alert in detector.check(p)]

    def test_content_ignores_case(self):
        rule = Rule(1, "x", "low", "TCP", content=b"attack")
        self.assertEqual(len(self.run_rule(rule, [packet(payload=b"an ATTACK")])), 1)

    def test_threshold_needs_all_hits_inside_the_window(self):
        rule = Rule(1, "x", "low", "TCP", count=3, seconds=10)
        self.assertEqual(self.run_rule(rule, [packet(0), packet(9), packet(18)]), [])
        self.assertEqual(len(self.run_rule(rule, [packet(0), packet(4), packet(8)])), 1)

    def test_distinct_ports_ignores_repeats(self):
        rule = Rule(1, "x", "low", "TCP", count=3, seconds=10, distinct_ports=True)
        self.assertEqual(self.run_rule(rule, [packet(i / 10, port=80) for i in range(9)]), [])

    def test_repeated_alert_is_held_back(self):
        rule = Rule(1, "x", "low", "TCP")
        self.assertEqual(len(self.run_rule(rule, [packet(0), packet(30), packet(61)])), 2)


class AuditRegressionTest(unittest.TestCase):
    """Bugs found in the December 2026 audit."""

    def test_encoded_attacks_are_found(self):
        rules = load_rules(RULES)
        for request in (b"GET /..%2f..%2fetc", b"GET /%2e%2e/%2e%2e/etc", b"GET /%252e%252e/%252e%252e/etc",
                        b"GET /?id=1%20union%20select", b"GET /?id=1 UNION SELECT 1", b"GET /?id=1+union++select"):
            with self.subTest(request):
                self.assertEqual(len(list(detect([packet(payload=request, flags="PA")], rules))), 1)

    def test_old_state_is_forgotten(self):
        detector = SignatureDetector([Rule(1, "x", "low", "TCP", count=5, seconds=10)])
        for i in range(5000):
            list(detector.check(packet(time=i / 10, src=str(i))))
        self.assertLess(len(detector._hits), 1500)


class AnomalyTest(unittest.TestCase):
    def alerts(self, counts):
        detector = RateAnomalyDetector()
        found = [a for w, n in enumerate(counts) for i in range(n) for a in detector.check(packet(w * 10 + i * 9 / n))]
        return found + list(detector.finish())

    def test_steady_traffic_is_quiet(self):
        self.assertEqual(self.alerts([60, 62, 58, 61, 60, 59, 61, 60]), [])

    def test_spike_after_warmup(self):
        self.assertEqual(len(self.alerts([60, 62, 58, 61, 60, 59, 400])), 1)

    def test_no_alert_while_learning(self):
        self.assertEqual(self.alerts([5, 400]), [])


class RuleFileTest(unittest.TestCase):
    def test_mistakes_are_reported(self):
        good = {"id": 1, "name": "x", "severity": "low", "protocol": "TCP"}
        cases = ["{", "[]", "[1]", json.dumps([good, good])]
        cases += [json.dumps([good | change]) for change in
                  ({"severity": "huge"}, {"typo": 1}, {"count": 5}, {"count": "5"}, {"content": 5}, {"count": True},
                   {"dst_port": "80"}, {"dst_port": 99999}, {"flags": "s"}, {"content": ""}, {"distinct_ports": "no"})]
        for text in cases:
            with self.subTest(text), tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "rules.json"
                path.write_text(text)
                with self.assertRaises(RuleError):
                    load_rules(path)


if __name__ == "__main__":
    unittest.main()

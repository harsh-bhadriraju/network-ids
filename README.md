# Network IDS

![CI](https://github.com/harsh-bhadriraju/network-ids/actions/workflows/ci.yml/badge.svg)

**Category:** Network Security / Threat Detection

An offline intrusion detection system. It checks a network capture against signature rules, looks for unusual traffic rates and writes alerts to a JSON log.

## Problem

Signatures only find known attacks, and anomaly detection alone raises unclear alerts. This project combines both to show their strengths and limits.

## Objectives

- Detect known patterns with readable rules
- Detect unusual behavior without a rule
- Produce logs that a SIEM can read

## Key features

- Rules in JSON, with port, flag, content and threshold conditions
- Port scan detection by counting distinct ports
- Anomaly detection against each host's own average
- Repeated alerts are held back for 60 seconds
- JSON Lines log that rotates at 1 MB
- Clear messages for mistakes in the rule file

## Technologies

Python 3.10 or newer, standard library only. Checked with `unittest`, Ruff and GitHub Actions.

## Architecture

```mermaid
flowchart LR
  A[PCAP file] --> B[Packet reader]
  R[rules.json] --> C
  B --> C[Signature detector]
  B --> D[Rate anomaly detector]
  C --> E[Alerts]
  D --> E
  E --> F[Terminal]
  E --> G[Rotating JSON log]
```

## Installation

```
git clone https://github.com/harsh-bhadriraju/network-ids.git
cd network-ids
python -m venv .venv
source .venv/bin/activate
pip install .
```

On Windows, activate with `.venv\Scripts\activate`.

## Usage

```
networkids examples/sample.pcap --rules config/rules.json
networkids capture.pcap --rules config/rules.json --log alerts.jsonl --min-severity medium
```

### Writing a rule

```json
{"id": 1003, "name": "Repeated SSH connections", "severity": "high",
 "protocol": "TCP", "dst_port": 22, "flags": "S", "count": 10, "seconds": 60}
```

| Field | Meaning |
|---|---|
| `protocol` | TCP, UDP, ICMP or ARP |
| `dst_port`, `flags`, `content` | Optional conditions. `content` ignores case |
| `count`, `seconds` | Matching packets needed within this time |
| `distinct_ports` | Count different ports instead of packets |
| `url_decode` | Undo URL encoding before looking for `content` |

### Anomaly detection

Packets are counted per host in 10-second windows. After 5 windows, a host raises an alert when it sends at least 50 packets and is more than 4 standard deviations above its moving average.

## Sample output

The included sample is made up by `examples/make_sample.py` and has five planted intrusions:

```
2025-12-29T09:20:31Z [MEDIUM] SYN port scan: 10.0.0.66 -> 10.0.0.2 (20 ports in 10s)
2025-12-29T09:20:59Z [HIGH] Repeated SSH connections: 10.0.0.66 -> 10.0.0.3 (10 matching packets in 60s)
2025-12-29T09:21:10Z [HIGH] SQL injection pattern in HTTP request: 10.0.0.66 -> 10.0.0.2 (port 80)
2025-12-29T09:21:15Z [HIGH] Path traversal in HTTP request: 10.0.0.66 -> 10.0.0.2 (port 80)
2025-12-29T09:21:50Z [MEDIUM] Unusual traffic rate: 10.0.0.12 (406 packets in 10s, usual is about 7)

5 alert(s): 3 high, 2 medium
```

## Security considerations

- Only reads files. It does not capture, block or send traffic.
- Capture files are untrusted, so every length is checked.
- Alert logs contain IP addresses and should be protected.

## Known limitations

- Offline only, so it is not a replacement for Suricata or Snort
- Content inside encrypted traffic cannot be seen
- A pattern split across packets is missed. So are SQL comments and variations such as `union all select`
- Attack traffic during the first windows is learned as normal
- Tested on made-up data only

## Future improvements

- Measure detection and false alarms on a public dataset
- Support negative conditions in rules

## Tests

```
python -m unittest discover tests
```

## Interview preparation

A beginner-friendly explanation of the code is in [INTERVIEW_PREPARATION.md](INTERVIEW_PREPARATION.md).

## Ethical and legal notice

For education, defense and authorized testing only. Use it only on systems, networks and data that
you own or have written permission to test. Unauthorized testing can be illegal.

## License

[MIT](LICENSE)

# Interview preparation: Network IDS

A study guide for explaining this project. Keep the code open next to it and find every part that is mentioned.

## 1. What problem does it solve?

A network capture can contain attacks that nobody notices. This tool reads a capture, compares packets with rules, looks for unusual traffic rates and writes alerts.

## 2. Why did I build it?

Write this answer in your own words, because an interviewer will notice a memorized one. Two honest starting points: did you want to know how tools like Snort and Suricata work inside? Which rule did you write or change yourself?

## 3. How does the architecture work?

`pcap.py` turns bytes into packets. `rules.py` loads and checks the rules. `engine.py` contains two detectors that see every packet. `cli.py` prints alerts and writes the log.

## 4. Important components

- **`pcap.py`** Reads the file and decodes Ethernet, IP, TCP and UDP.
- **`rules.py`** The `Rule` class and strict checks of the rule file.
- **`engine.py`** `SignatureDetector` and `RateAnomalyDetector`.
- **`config/rules.json`** The rules themselves.

## 5. Important functions

- **`Rule.matches()`** Compares protocol, port, flags and content.
- **`decode_url()`** Undoes URL encoding twice before searching for content.
- **`SignatureDetector.check()`** Counts matches per source and target in a time window and holds back repeats.
- **`RateAnomalyDetector.finish()`** Compares each host with its own average at the end of every window.

## 6. Detection logic

Signatures look for something known, such as 20 different ports within 10 seconds. Anomaly detection learns the average and spread of packets per host and reports a window that is more than 4 deviations above it.

## 7. Technologies and reasons

- **Python standard library:** The reader was written by hand to learn the packet formats, and was compared with Scapy.
- **JSON rules:** Easy to read and check.
- **Rotating log files:** The log cannot fill the disk.

## 8. Which security problems does it address?

Port scans, repeated SSH connections, path traversal, SQL injection patterns, Telnet use and floods.

## 9. Limitations

- Works on files, not live
- Cannot look inside encrypted traffic
- Patterns split across packets are missed
- Variations such as `union all select` are missed
- A flood of fake addresses uses a lot of memory for about a minute

## 10. What would I improve next?

Reassemble TCP streams, then measure detections and false alarms on a public dataset.

## 11. Ten interview questions

**1. What is the difference between an IDS and an IPS?**

An IDS reports. An IPS sits in the traffic path and can also block.

**2. Signature or anomaly detection?**

Signatures are precise but only know old attacks. Anomalies can show new ones but cause more false alarms. That is why both are used.

**3. What does a SYN scan look like?**

Many packets with only the SYN flag from one source to many ports.

**4. How do attackers avoid signatures?**

Encoding, splitting data across packets, encryption or going slowly.

**5. Why hold back repeated alerts?**

A thousand copies of one alert hide the others. This is called alert fatigue.

**6. Why an exponentially weighted average?**

It needs only two numbers per host and adapts slowly to changes.

**7. Why does the detector not learn from a spike?**

Otherwise the attack would become the new normal.

**8. What if the attack happens while learning?**

It is learned as normal. That is a known weakness of this method.

**9. Why check every length in the reader?**

A capture file is untrusted input. Wrong lengths could crash the program or waste memory.

**10. Tell me about a bug you fixed.**

Rules missed `%2e%2e` in place of `..`, so simple encoding avoided detection. I added decoding. Wrong rule types, such as a port written as text, were also accepted silently and never matched. They are now rejected.

## 12. Five changes to make yourself

1. Write a rule for connections to port 3389 and test it with your own sample packet.
2. Extend the SQL injection rule to find `union all select`.
3. Change the anomaly limit from 4 to 2 and count the false alarms.
4. Add an `--ignore` option for trusted addresses.
5. Capture your own computer's traffic with Wireshark, save it as pcap, and explain the result.

Commit each change yourself, with a message that says what you changed and why.

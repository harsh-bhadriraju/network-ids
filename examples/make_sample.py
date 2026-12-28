"""Create sample.pcap: made-up traffic with five planted intrusions."""
from pathlib import Path

from packets import save, tcp

SYN, ACK = 0x02, 0x10
START = 1_767_000_000.0
packets = []


def add(second: float, data: bytes) -> None:
    packets.append((START + second, data))


# Two minutes of normal web traffic
for i in range(240):
    pc = f"10.0.0.{11 + i % 3}"
    page = [b"GET / HTTP/1.1\r\n\r\n", b"GET /news?id=4 HTTP/1.1\r\n\r\n"][i % 2]
    add(i / 2, tcp(pc, "10.0.0.2", 50000 + i, 80, data=page))
# 1. Port scan
for port in range(100, 125):
    add(30 + port / 100, tcp("10.0.0.66", "10.0.0.2", 60000, port, SYN))
# 2. Repeated SSH connections
for i in range(12):
    add(50 + i, tcp("10.0.0.66", "10.0.0.3", 61000 + i, 22, SYN))
# 3 and 4. Web attack patterns
add(70, tcp("10.0.0.66", "10.0.0.2", 62000, 80, data=b"GET /item?id=1+UNION+SELECT+1,2 HTTP/1.1\r\n\r\n"))
add(75, tcp("10.0.0.66", "10.0.0.2", 62001, 80, data=b"GET /../../etc/hosts HTTP/1.1\r\n\r\n"))
# 5. A normally quiet computer suddenly sends far more than usual
for i in range(400):
    add(100 + i / 50, tcp("10.0.0.12", "10.0.0.2", 63000, 443, ACK))

target = Path(__file__).with_name("sample.pcap")
save(target, packets)
print(f"Wrote {len(packets)} packets to {target.name}")

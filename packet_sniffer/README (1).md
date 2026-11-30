# Python Packet Sniffer

A simple network packet sniffer built with Python and [Scapy](https://scapy.net/).
It captures live traffic, breaks each packet down into its layers, and prints useful details such as source/destination addresses, protocol, ports, and payload preview.

Built as a learning project to understand packet structure, how data flows through a network, and the basics of common protocols.

## Features

- Live packet capture on a chosen network interface
- Protocol detection: **ARP, TCP, UDP, DNS, ICMP** (IPv4 and IPv6)
- Shows source/destination IPs, ports, and TCP flags (SYN, ACK, FIN, ...)
- Extracts DNS query names
- Printable payload preview (first 60 bytes)
- BPF filters (e.g. `tcp port 80`)
- Summary of captured packets per protocol
- Save captures to a `.pcap` file (open it later in Wireshark)

## Requirements

- Python 3.8+
- Scapy (`pip install -r requirements.txt`)
- Administrator / root privileges
- **Windows only:** [Npcap](https://npcap.com) installed with *"Install Npcap in WinPcap API-compatible Mode"* enabled

## Installation

```bash
git clone <your-repo-url>
cd packet_sniffer
pip install -r requirements.txt
```

## Usage

Run from a terminal with admin/root privileges.

```bash
# Capture 20 packets
python packet_sniffer.py -c 20

# Capture until Ctrl+C
python packet_sniffer.py

# Choose an interface
python packet_sniffer.py -i "Wi-Fi" -c 50

# Only HTTP traffic
python packet_sniffer.py -f "tcp port 80"

# Only DNS traffic, and save to a pcap file
python packet_sniffer.py -f "udp port 53" -o dns.pcap
```

### Options

| Option | Description |
|--------|-------------|
| `-i`, `--iface` | Network interface (e.g. `eth0`, `wlan0`, `Wi-Fi`) |
| `-c`, `--count` | Number of packets to capture (`0` = until Ctrl+C) |
| `-f`, `--filter` | BPF filter expression |
| `-o`, `--out` | Save captured packets to a `.pcap` file |

To list interfaces on Windows:

```bash
python -c "from scapy.all import show_interfaces; show_interfaces()"
```

### Example output

```
Sniffing... press Ctrl+C to stop.

[14:02:11] DNS      192.168.1.5 -> 8.8.8.8  53000 -> 53 query=example.com.
[14:02:11] TCP      192.168.1.5 -> 93.184.216.34  51234 -> 80 flags=S
[14:02:11] TCP      93.184.216.34 -> 192.168.1.5  80 -> 51234 flags=SA
[14:02:12] TCP      192.168.1.5 -> 93.184.216.34  51234 -> 80 flags=PA
           payload: GET / HTTP/1.1..Host: example.com..User-Agent: ...

--- Summary ---
Total packets: 20
  TCP      14
  DNS      4
  ARP      2
```

## How it works

1. `sniff()` from Scapy captures packets and calls `process_packet()` for each one.
2. `process_packet()` checks which layers exist in the packet (`ARP`, `IP`, `TCP`, `UDP`, `ICMP`, `DNS`).
3. Relevant fields are extracted and printed; the payload (`Raw` layer) is converted to printable text.
4. On exit, a summary is printed and the capture is optionally saved with `wrpcap()`.

## Troubleshooting

| Problem | Fix |
|---------|-----|
| `No libpcap provider available` / `winpcap is not installed` | Install Npcap (with WinPcap API-compatible mode), then restart the terminal |
| `Permission denied` | Run as Administrator (Windows) or with `sudo` (Linux/macOS) |
| No packets captured | Pick the right interface with `-i` and generate some traffic (e.g. `ping google.com`) |
| Payload looks like random characters | The traffic is encrypted (HTTPS/TLS) |

## Ideas for improvement

- Raw-socket version using `socket` and `struct` to parse headers manually
- HTTP request/response parsing
- Colored output per protocol
- Detect suspicious activity (port scans, ARP spoofing)
- Simple GUI or web dashboard

## Disclaimer

This tool is for **educational purposes only**. Capture traffic only on networks you own or have explicit permission to monitor. Unauthorized interception of network traffic may be illegal.

## License

MIT

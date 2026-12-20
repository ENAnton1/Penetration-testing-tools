# Python Packet Sniffer

A simple network packet sniffer with **ARP spoofing detection**, built with Python and [Scapy](https://scapy.net/).
It captures live traffic, breaks each packet down into its layers, and prints useful details such as source/destination addresses, protocol, ports, and payload preview.

Built as a learning project to understand packet structure, how data flows through a network, and the basics of common protocols.

## Features

- Live packet capture on a chosen network interface
- Protocol detection: **ARP, TCP, UDP, DNS, ICMP, ICMPv6** (IPv4 and IPv6)
- Shows source/destination IPs, ports, and TCP flags (SYN, ACK, FIN, ...)
- Extracts DNS names from queries and responses
- Warns about possible ARP spoofing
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
git clone https://github.com/<username>/packet-sniffer.git
cd packet-sniffer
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

# Watch ARP only, with your router's real address
python packet_sniffer.py -f "arp" --trust 192.168.1.1=aa:bb:cc:dd:ee:ff
```

### Options

| Option | Description |
|--------|-------------|
| `-i`, `--iface` | Network interface (e.g. `eth0`, `wlan0`, `Wi-Fi`) |
| `-c`, `--count` | Number of packets to capture (`0` = until Ctrl+C) |
| `-f`, `--filter` | BPF filter expression |
| `-o`, `--out` | Save captured packets to a `.pcap` file |
| `--trust IP=MAC` | Known-good address, such as your router (repeatable) |

To list interfaces on Windows:

```bash
python -c "from scapy.all import show_interfaces; show_interfaces()"
```

### Example output

Illustrative output for a spoofed router address:

```
[14:02:11] ARP      192.168.1.1 -> 192.168.1.5  is-at sender-mac=aa:aa:aa:aa:aa:aa
[14:02:15] ARP      192.168.1.1 -> 192.168.1.5  is-at sender-mac=bb:bb:bb:bb:bb:bb
  [!] ARP SPOOFING WARNING: 192.168.1.1 was at aa:aa:aa:aa:aa:aa, now claimed by bb:bb:bb:bb:bb:bb
```

## ARP spoofing detection

ARP has no authentication, so any device on the LAN can claim any IP address. An attacker can use this to sit between you and your router.

The detector (`arp_detector.py`) warns when:

1. An IP address that was already seen is claimed by a different MAC address.
2. The Ethernet source MAC differs from the sender MAC inside the ARP message.

**Limitations**

- A warning is a sign to investigate, not proof. DHCP reassigning an IP, a replaced device or router failover can trigger it.
- Without `--trust`, the first address seen is assumed to be correct, even if an attack is already running.
- A BPF filter that excludes ARP (e.g. `tcp port 80`) disables detection.
- It detects only; it does not block anything.

## How it works

1. `sniff()` from Scapy captures packets and calls `process_packet()` for each one.
2. `process_packet()` checks which layers exist in the packet (`ARP`, `IP`, `IPv6`, `TCP`, `UDP`, `ICMP`, `DNS`).
3. Relevant fields are extracted and printed; the payload (`Raw` layer) is converted to printable text.
4. ARP packets are also passed to `ArpSpoofDetector`.
5. With `-o`, each packet is written to the file as it arrives. A summary is printed on exit.

## Running the tests

The tests use hand-made packets, so they need no root access and no network:

```bash
python -m unittest -v
```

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
- Detect other attacks (DNS spoofing, DHCP starvation)
- Simple GUI or web dashboard

## Disclaimer

This tool is for **educational purposes only**. Capture traffic only on networks you own or have explicit permission to monitor. Unauthorized interception of network traffic may be illegal.

## License

MIT

#!/usr/bin/env python3
"""
Simple packet sniffer using scapy.
Run with admin/root privileges:  sudo python3 packet_sniffer.py -c 20
Only capture traffic on networks you own or have permission to test.
"""

import argparse
from collections import Counter
from datetime import datetime

from scapy.all import sniff, wrpcap, ARP, IP, IPv6, TCP, UDP, ICMP, DNS, Raw

captured_packets = []   # all packets, so we can save them to a .pcap file
protocol_stats = Counter()  # how many packets per protocol


def payload_preview(pkt, limit=60):
    """Return the first `limit` bytes of the payload as printable text."""
    if Raw in pkt:
        data = bytes(pkt[Raw].load)[:limit]
        return "".join(chr(b) if 32 <= b < 127 else "." for b in data)
    return ""


def process_packet(pkt):
    """Called by scapy for every captured packet."""
    captured_packets.append(pkt)
    time_str = datetime.now().strftime("%H:%M:%S")

    proto, src, dst, info = "OTHER", "?", "?", ""

    if ARP in pkt:
        proto = "ARP"
        src, dst = pkt[ARP].psrc, pkt[ARP].pdst
        info = "who-has" if pkt[ARP].op == 1 else "is-at"

    elif IP in pkt or IPv6 in pkt:
        ip = pkt[IP] if IP in pkt else pkt[IPv6]
        src, dst = ip.src, ip.dst

        if TCP in pkt:
            proto = "TCP"
            info = f"{pkt[TCP].sport} -> {pkt[TCP].dport} flags={pkt[TCP].flags}"
        elif UDP in pkt:
            proto = "UDP"
            info = f"{pkt[UDP].sport} -> {pkt[UDP].dport}"
            if DNS in pkt and pkt[DNS].qd is not None:
                proto = "DNS"
                info += f" query={pkt[DNS].qd.qname.decode(errors='ignore')}"
        elif ICMP in pkt:
            proto = "ICMP"
            info = f"type={pkt[ICMP].type} code={pkt[ICMP].code}"
        else:
            proto = "IP-OTHER"

    protocol_stats[proto] += 1

    print(f"[{time_str}] {proto:<8} {src} -> {dst}  {info}")
    preview = payload_preview(pkt)
    if preview:
        print(f"           payload: {preview}")


def main():
    parser = argparse.ArgumentParser(description="Simple packet sniffer")
    parser.add_argument("-i", "--iface", help="network interface (e.g. eth0, wlan0)")
    parser.add_argument("-c", "--count", type=int, default=0,
                        help="number of packets to capture (0 = until Ctrl+C)")
    parser.add_argument("-f", "--filter", default="",
                        help="BPF filter, e.g. 'tcp port 80' or 'udp port 53'")
    parser.add_argument("-o", "--out", help="save captured packets to a .pcap file")
    args = parser.parse_args()

    print("Sniffing... press Ctrl+C to stop.\n")
    try:
        sniff(iface=args.iface, filter=args.filter, count=args.count,
            prn=process_packet, store=False)
    except KeyboardInterrupt:
        pass

    print("\n--- Summary ---")
    print(f"Total packets: {len(captured_packets)}")
    for proto, n in protocol_stats.most_common():
        print(f"  {proto:<8} {n}")

    if args.out and captured_packets:
        wrpcap(args.out, captured_packets)
        print(f"Saved to {args.out}")


if __name__ == "__main__":
    main()

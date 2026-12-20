#!/usr/bin/env python3
"""
Simple packet sniffer using scapy, with ARP spoofing detection.
Run with admin/root privileges:  sudo python3 packet_sniffer.py -c 20
Only capture traffic on networks you own or have permission to test.
"""

import argparse
import sys
from collections import Counter
from datetime import datetime

from scapy.all import sniff, PcapWriter, ARP, IP, IPv6, TCP, UDP, ICMP, DNS, Raw
from scapy.error import Scapy_Exception

from arp_detector import ArpSpoofDetector

protocol_stats = Counter()     # how many packets per protocol
detector = ArpSpoofDetector()  # replaced in main() if --trust is used
alert_count = 0
writer = None                  # PcapWriter, only when -o is used


def printable(data):
    """Turn bytes into safe printable text (blocks terminal escape codes)."""
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data)


def payload_preview(pkt, limit=60):
    """Return the first `limit` bytes of the payload as printable text."""
    if Raw in pkt:
        return printable(bytes(pkt[Raw].load)[:limit])
    return ""


def process_packet(pkt):
    """Called by scapy for every captured packet."""
    global alert_count

    if writer:
        writer.write(pkt)  # save as we go, so memory does not keep growing

    time_str = datetime.now().strftime("%H:%M:%S")
    proto, src, dst, info = "OTHER", "?", "?", ""

    if ARP in pkt:
        proto = "ARP"
        src, dst = pkt[ARP].psrc, pkt[ARP].pdst
        op = "who-has" if pkt[ARP].op == 1 else "is-at"
        info = f"{op} sender-mac={pkt[ARP].hwsrc}"

    elif IP in pkt or IPv6 in pkt:
        ip = pkt[IP] if IP in pkt else pkt[IPv6]
        src, dst = ip.src, ip.dst

        if TCP in pkt:
            proto = "TCP"
            info = f"{pkt[TCP].sport} -> {pkt[TCP].dport} flags={pkt[TCP].flags}"
        elif UDP in pkt:
            proto = "UDP"
            info = f"{pkt[UDP].sport} -> {pkt[UDP].dport}"
            if DNS in pkt and pkt[DNS].qd:
                proto = "DNS"
                kind = "response" if pkt[DNS].qr else "query"
                info += f" {kind}={printable(pkt[DNS].qd[0].qname)}"
        elif ICMP in pkt:
            proto = "ICMP"
            info = f"type={pkt[ICMP].type} code={pkt[ICMP].code}"
        elif IPv6 in pkt and pkt[IPv6].payload.name.startswith("ICMPv6"):
            proto = "ICMPv6"
        else:
            proto = "IP-OTHER"

    protocol_stats[proto] += 1

    print(f"[{time_str}] {proto:<8} {src} -> {dst}  {info}")
    preview = payload_preview(pkt)
    if preview:
        print(f"           payload: {preview}")

    for message in detector.check(pkt):
        alert_count += 1
        print(f"  [!] ARP SPOOFING WARNING: {message}")


def parse_trust(value):
    """Parse an IP=MAC pair given to --trust."""
    ip, sep, mac = value.partition("=")
    if not sep or not ip or len(mac.split(":")) != 6:
        raise argparse.ArgumentTypeError("use IP=MAC, e.g. 192.168.1.1=aa:bb:cc:dd:ee:ff")
    return ip, mac


def main():
    global detector, writer

    parser = argparse.ArgumentParser(description="Simple packet sniffer")
    parser.add_argument("-i", "--iface", help="network interface (e.g. eth0, wlan0)")
    parser.add_argument("-c", "--count", type=int, default=0,
                        help="number of packets to capture (0 = until Ctrl+C)")
    parser.add_argument("-f", "--filter", default="",
                        help="BPF filter, e.g. 'tcp port 80' or 'udp port 53'")
    parser.add_argument("-o", "--out", help="save captured packets to a .pcap file")
    parser.add_argument("--trust", action="append", type=parse_trust, default=[],
                        metavar="IP=MAC",
                        help="known-good address, e.g. your router (repeatable)")
    args = parser.parse_args()

    detector = ArpSpoofDetector(dict(args.trust))

    try:
        if args.out:
            writer = PcapWriter(args.out, sync=True)
        print("Sniffing... press Ctrl+C to stop.\n")
        sniff(iface=args.iface, filter=args.filter, count=args.count,
              prn=process_packet, store=False)
    except KeyboardInterrupt:
        pass
    except PermissionError:
        sys.exit("Error: permission denied. Run as Administrator or with sudo.")
    except (OSError, ValueError, Scapy_Exception) as error:
        sys.exit(f"Error: {error}")
    finally:
        if writer:
            writer.close()

    print("\n--- Summary ---")
    print(f"Total packets: {sum(protocol_stats.values())}")
    for proto, n in protocol_stats.most_common():
        print(f"  {proto:<8} {n}")
    print(f"ARP spoofing warnings: {alert_count}")
    if args.out:
        print(f"Saved to {args.out}")


if __name__ == "__main__":
    main()

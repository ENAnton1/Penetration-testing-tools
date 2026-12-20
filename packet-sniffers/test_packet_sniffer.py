"""Tests using hand-made packets (no root and no network needed)."""

import io
import unittest
from contextlib import redirect_stdout

from scapy.all import ARP, DNS, DNSQR, DNSRR, Ether, ICMPv6EchoRequest, IP, IPv6, UDP

import packet_sniffer
from arp_detector import ArpSpoofDetector

ROUTER_IP = "192.168.1.1"
ROUTER_MAC = "aa:aa:aa:aa:aa:aa"
ATTACKER_MAC = "bb:bb:bb:bb:bb:bb"


def arp(ip, mac, ether_src=None):
    return Ether(src=ether_src or mac) / ARP(op=2, psrc=ip, hwsrc=mac)


def output_of(pkt):
    """Send a packet through the sniffer and return what it prints."""
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        packet_sniffer.process_packet(Ether(bytes(pkt)))
    return buffer.getvalue()


class ArpDetectorTests(unittest.TestCase):
    def test_normal_traffic_is_quiet(self):
        detector = ArpSpoofDetector()
        for _ in range(3):
            self.assertEqual(detector.check(arp(ROUTER_IP, ROUTER_MAC)), [])

    def test_changed_mac_raises_alert_once(self):
        detector = ArpSpoofDetector()
        detector.check(arp(ROUTER_IP, ROUTER_MAC))
        self.assertEqual(len(detector.check(arp(ROUTER_IP, ATTACKER_MAC))), 1)
        self.assertEqual(detector.check(arp(ROUTER_IP, ATTACKER_MAC)), [])

    def test_trusted_entry_catches_first_packet(self):
        detector = ArpSpoofDetector({ROUTER_IP: ROUTER_MAC.upper()})
        self.assertEqual(len(detector.check(arp(ROUTER_IP, ATTACKER_MAC))), 1)
        self.assertEqual(detector.check(arp(ROUTER_IP, ROUTER_MAC)), [])

    def test_ethernet_mismatch(self):
        detector = ArpSpoofDetector()
        pkt = arp(ROUTER_IP, ROUTER_MAC, ether_src=ATTACKER_MAC)
        self.assertEqual(len(detector.check(pkt)), 1)

    def test_arp_probes_are_ignored(self):
        detector = ArpSpoofDetector()
        detector.check(arp("0.0.0.0", ROUTER_MAC))
        self.assertEqual(detector.check(arp("0.0.0.0", ATTACKER_MAC)), [])


class SnifferTests(unittest.TestCase):
    def test_dns_response_label(self):
        pkt = Ether() / IP() / UDP(sport=53, dport=5000) / DNS(
            qr=1, qd=DNSQR(qname="example.com"),
            an=DNSRR(rrname="example.com", rdata="1.2.3.4"))
        self.assertIn("response=example.com.", output_of(pkt))

    def test_dns_without_question_does_not_crash(self):
        pkt = Ether() / IP() / UDP(sport=5353, dport=5353) / DNS(
            qr=1, qd=[], an=DNSRR(rrname="a.local", rdata="1.2.3.4"))
        self.assertIn("UDP", output_of(pkt))

    def test_escape_codes_are_removed(self):
        pkt = Ether() / IP() / UDP(sport=5000, dport=53) / DNS(
            qd=DNSQR(qname=b"\x1b[31mevil.com"))
        self.assertNotIn("\x1b", output_of(pkt))

    def test_icmpv6(self):
        pkt = Ether(dst="33:33:00:00:00:01") / IPv6(src="fe80::1", dst="ff02::1") / ICMPv6EchoRequest()
        self.assertIn("ICMPv6", output_of(pkt))


if __name__ == "__main__":
    unittest.main()

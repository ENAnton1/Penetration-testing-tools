"""Detect ARP spoofing by watching which MAC address claims each IP."""

from scapy.all import ARP, Ether

# Values that do not identify a real host
IGNORED_IPS = {"0.0.0.0"}  # ARP probes are sent with this source IP


class ArpSpoofDetector:
    def __init__(self, trusted=None):
        # trusted: {ip: mac} pairs you already know are correct (e.g. your router)
        self.trusted = {ip: mac.lower() for ip, mac in (trusted or {}).items()}
        self.table = dict(self.trusted)  # ip -> last MAC seen
        self._reported = set()           # avoid repeating the same alert

    def check(self, pkt):
        """Return a list of alert messages for this packet (empty if clean)."""
        if ARP not in pkt:
            return []

        ip = pkt[ARP].psrc
        mac = pkt[ARP].hwsrc.lower()
        alerts = []

        # 1) The Ethernet sender and the MAC inside the ARP message should match
        if Ether in pkt and pkt[Ether].src.lower() != mac:
            self._alert(alerts, ("mismatch", ip, mac),
                        f"Ethernet source {pkt[Ether].src} does not match "
                        f"ARP sender {mac} (claiming {ip})")

        if ip in IGNORED_IPS:
            return alerts

        # 2) An IP we already know is now claimed by a different MAC
        known = self.table.get(ip)
        if known and known != mac:
            self._alert(alerts, ("changed", ip, mac),
                        f"{ip} was at {known}, now claimed by {mac}")

        # A trusted entry is never overwritten
        if ip not in self.trusted:
            self.table[ip] = mac

        return alerts

    def _alert(self, alerts, key, message):
        if key not in self._reported:
            self._reported.add(key)
            alerts.append(message)

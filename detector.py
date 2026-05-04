"""
Net_Sentinel - Anomaly Detection Engine
Rule-based + statistical anomaly detection for network packets.
"""

import logging
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional

logger = logging.getLogger("net_sentinel.detector")


# ---------------------------------------------------------------------------
# Severity levels & alert structure
# ---------------------------------------------------------------------------

class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass
class Alert:
    rule_id: str
    severity: Severity
    description: str
    src_ip: Optional[str]
    dst_ip: Optional[str]
    protocol: Optional[str]
    packet_meta: dict = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "description": self.description,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "protocol": self.protocol,
            "timestamp": self.timestamp,
            **self.packet_meta,
        }


# ---------------------------------------------------------------------------
# Statistical trackers
# ---------------------------------------------------------------------------

class _RateTracker:
    """Sliding-window packet-rate tracker per (src_ip, dst_port) key."""

    def __init__(self, window_seconds: int = 10):
        self.window = window_seconds
        self._events: Dict[str, deque] = defaultdict(deque)

    def record(self, key: str) -> int:
        now = time.monotonic()
        q = self._events[key]
        q.append(now)
        cutoff = now - self.window
        while q and q[0] < cutoff:
            q.popleft()
        return len(q)

    def rate(self, key: str) -> int:
        now = time.monotonic()
        q = self._events[key]
        cutoff = now - self.window
        while q and q[0] < cutoff:
            q.popleft()
        return len(q)


class _SynTracker:
    """Counts SYN-only packets per source IP (port-scan / flood detection)."""

    def __init__(self, window_seconds: int = 5):
        self.window = window_seconds
        self._events: Dict[str, deque] = defaultdict(deque)
        self._dst_ports: Dict[str, set] = defaultdict(set)

    def record(self, src_ip: str, dst_port: int) -> tuple[int, int]:
        now = time.monotonic()
        q = self._events[src_ip]
        q.append(now)
        self._dst_ports[src_ip].add(dst_port)
        cutoff = now - self.window
        while q and q[0] < cutoff:
            q.popleft()
        return len(q), len(self._dst_ports[src_ip])


# ---------------------------------------------------------------------------
# Main detector
# ---------------------------------------------------------------------------

class AnomalyDetector:
    """
    Evaluates parsed packet records against a set of detection rules
    and emits Alert objects for any matches.
    """

    # Tunable thresholds ------------------------------------------------
    PORT_SCAN_SYN_THRESHOLD = 20          # SYNs from one IP in 5s
    PORT_SCAN_PORT_DIVERSITY = 15         # distinct dst ports
    SYN_FLOOD_THRESHOLD = 100            # SYNs/s to one dst
    ICMP_FLOOD_THRESHOLD = 50            # ICMP packets in 10s from one src
    DNS_AMPLIFICATION_THRESHOLD = 30     # UDP/53 responses in 10s to one dst
    LARGE_PAYLOAD_BYTES = 10_000         # bytes — data exfil heuristic
    BLACKLISTED_PORTS = {23, 135, 137, 138, 139, 445, 3389}  # Telnet, SMB, RDP
    PRIVATE_RANGES = (
        "10.", "172.16.", "172.17.", "172.18.", "172.19.",
        "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
        "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
        "172.30.", "172.31.", "192.168.",
    )
    # -------------------------------------------------------------------

    def __init__(self):
        self._syn_tracker = _SynTracker(window_seconds=5)
        self._icmp_tracker = _RateTracker(window_seconds=10)
        self._dns_tracker = _RateTracker(window_seconds=10)
        self._flood_tracker = _RateTracker(window_seconds=1)
        self._arp_table: Dict[str, str] = {}   # ip -> mac (ARP spoofing)
        self.alert_callbacks: List = []
        self.total_alerts = 0
        self.alerts_by_severity: Dict[str, int] = defaultdict(int)

    # ------------------------------------------------------------------
    # Public
    # ------------------------------------------------------------------

    def register_alert_callback(self, cb) -> None:
        self.alert_callbacks.append(cb)

    def analyse(self, packet: dict) -> List[Alert]:
        """Run all detection rules against a parsed packet record."""
        alerts: List[Alert] = []
        proto = packet.get("protocol", "")

        alerts += self._rule_blacklisted_port(packet)
        alerts += self._rule_suspicious_flags(packet)
        alerts += self._rule_large_payload(packet)
        alerts += self._rule_cleartext_protocols(packet)

        if proto == "TCP":
            alerts += self._rule_port_scan(packet)
            alerts += self._rule_syn_flood(packet)

        if proto == "ICMP":
            alerts += self._rule_icmp_flood(packet)

        if proto == "UDP":
            alerts += self._rule_dns_amplification(packet)

        if proto == "ARP":
            alerts += self._rule_arp_spoofing(packet)

        alerts += self._rule_external_to_internal(packet)

        for alert in alerts:
            self._emit(alert)

        return alerts

    # ------------------------------------------------------------------
    # Detection rules
    # ------------------------------------------------------------------

    def _rule_blacklisted_port(self, pkt: dict) -> List[Alert]:
        dst_port = pkt.get("dst_port")
        if dst_port in self.BLACKLISTED_PORTS:
            return [Alert(
                rule_id="R001",
                severity=Severity.HIGH,
                description=f"Traffic to high-risk port {dst_port} ({self._port_label(dst_port)})",
                src_ip=pkt.get("src_ip"),
                dst_ip=pkt.get("dst_ip"),
                protocol=pkt.get("protocol"),
                packet_meta={"dst_port": dst_port},
            )]
        return []

    def _rule_suspicious_flags(self, pkt: dict) -> List[Alert]:
        flags = set(pkt.get("flags") or [])
        # NULL scan (no flags)
        if pkt.get("protocol") == "TCP" and not flags:
            return [Alert(
                rule_id="R002",
                severity=Severity.MEDIUM,
                description="TCP NULL scan detected (no flags set)",
                src_ip=pkt.get("src_ip"), dst_ip=pkt.get("dst_ip"),
                protocol="TCP",
            )]
        # XMAS scan (FIN+PSH+URG)
        if {"FIN", "PSH", "URG"}.issubset(flags):
            return [Alert(
                rule_id="R003",
                severity=Severity.MEDIUM,
                description="TCP XMAS scan detected (FIN+PSH+URG)",
                src_ip=pkt.get("src_ip"), dst_ip=pkt.get("dst_ip"),
                protocol="TCP",
            )]
        return []

    def _rule_port_scan(self, pkt: dict) -> List[Alert]:
        flags = set(pkt.get("flags") or [])
        if "SYN" not in flags or "ACK" in flags:
            return []
        src = pkt.get("src_ip", "")
        dst_port = pkt.get("dst_port", 0)
        syn_count, port_count = self._syn_tracker.record(src, dst_port)

        alerts = []
        if syn_count >= self.PORT_SCAN_SYN_THRESHOLD:
            alerts.append(Alert(
                rule_id="R004",
                severity=Severity.HIGH,
                description=f"Possible port scan from {src}: {syn_count} SYNs in 5s across {port_count} ports",
                src_ip=src, dst_ip=pkt.get("dst_ip"), protocol="TCP",
                packet_meta={"syn_count": syn_count, "port_count": port_count},
            ))
        return alerts

    def _rule_syn_flood(self, pkt: dict) -> List[Alert]:
        flags = set(pkt.get("flags") or [])
        if "SYN" not in flags or "ACK" in flags:
            return []
        key = f"{pkt.get('src_ip')}->{pkt.get('dst_ip')}:{pkt.get('dst_port')}"
        rate = self._flood_tracker.record(key)
        if rate >= self.SYN_FLOOD_THRESHOLD:
            return [Alert(
                rule_id="R005",
                severity=Severity.CRITICAL,
                description=f"SYN flood detected: {rate} SYNs/s to {pkt.get('dst_ip')}:{pkt.get('dst_port')}",
                src_ip=pkt.get("src_ip"), dst_ip=pkt.get("dst_ip"), protocol="TCP",
                packet_meta={"rate_per_sec": rate},
            )]
        return []

    def _rule_icmp_flood(self, pkt: dict) -> List[Alert]:
        src = pkt.get("src_ip", "unknown")
        count = self._icmp_tracker.record(src)
        if count >= self.ICMP_FLOOD_THRESHOLD:
            return [Alert(
                rule_id="R006",
                severity=Severity.HIGH,
                description=f"ICMP flood from {src}: {count} packets in 10s",
                src_ip=src, dst_ip=pkt.get("dst_ip"), protocol="ICMP",
                packet_meta={"count_10s": count},
            )]
        return []

    def _rule_dns_amplification(self, pkt: dict) -> List[Alert]:
        if pkt.get("src_port") != 53:
            return []
        dst = pkt.get("dst_ip", "unknown")
        count = self._dns_tracker.record(dst)
        if count >= self.DNS_AMPLIFICATION_THRESHOLD:
            return [Alert(
                rule_id="R007",
                severity=Severity.HIGH,
                description=f"DNS amplification suspected: {count} DNS replies to {dst} in 10s",
                src_ip=pkt.get("src_ip"), dst_ip=dst, protocol="UDP",
                packet_meta={"dns_reply_count": count},
            )]
        return []

    def _rule_large_payload(self, pkt: dict) -> List[Alert]:
        if pkt.get("payload_size", 0) >= self.LARGE_PAYLOAD_BYTES:
            return [Alert(
                rule_id="R008",
                severity=Severity.MEDIUM,
                description=f"Large payload ({pkt['payload_size']} bytes) — possible data exfiltration",
                src_ip=pkt.get("src_ip"), dst_ip=pkt.get("dst_ip"),
                protocol=pkt.get("protocol"),
                packet_meta={"payload_bytes": pkt["payload_size"]},
            )]
        return []

    def _rule_cleartext_protocols(self, pkt: dict) -> List[Alert]:
        risky = {21: "FTP", 23: "Telnet", 80: "HTTP", 110: "POP3", 143: "IMAP"}
        dst_port = pkt.get("dst_port")
        if dst_port in risky:
            return [Alert(
                rule_id="R009",
                severity=Severity.LOW,
                description=f"Cleartext protocol in use: {risky[dst_port]} (port {dst_port})",
                src_ip=pkt.get("src_ip"), dst_ip=pkt.get("dst_ip"),
                protocol=pkt.get("protocol"),
                packet_meta={"cleartext_protocol": risky[dst_port]},
            )]
        return []

    def _rule_arp_spoofing(self, pkt: dict) -> List[Alert]:
        ip = pkt.get("src_ip")
        mac = pkt.get("src_mac")
        if not ip or not mac:
            return []
        if ip in self._arp_table and self._arp_table[ip] != mac:
            return [Alert(
                rule_id="R010",
                severity=Severity.CRITICAL,
                description=f"ARP spoofing: IP {ip} changed MAC from {self._arp_table[ip]} to {mac}",
                src_ip=ip, dst_ip=pkt.get("dst_ip"), protocol="ARP",
                packet_meta={"old_mac": self._arp_table[ip], "new_mac": mac},
            )]
        self._arp_table[ip] = mac
        return []

    def _rule_external_to_internal(self, pkt: dict) -> List[Alert]:
        """Flag unsolicited external → internal traffic on sensitive ports."""
        src = pkt.get("src_ip", "")
        dst = pkt.get("dst_ip", "")
        dst_port = pkt.get("dst_port")
        if (
            not self._is_private(src)
            and self._is_private(dst)
            and dst_port in {22, 3306, 5432, 6379, 27017}
        ):
            return [Alert(
                rule_id="R011",
                severity=Severity.HIGH,
                description=f"External host {src} probing internal service on port {dst_port}",
                src_ip=src, dst_ip=dst, protocol=pkt.get("protocol"),
                packet_meta={"dst_port": dst_port},
            )]
        return []

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _emit(self, alert: Alert) -> None:
        self.total_alerts += 1
        self.alerts_by_severity[alert.severity.value] += 1
        logger.warning("[%s] %s", alert.rule_id, alert.description)
        for cb in self.alert_callbacks:
            try:
                cb(alert)
            except Exception as exc:
                logger.error("Alert callback error: %s", exc)

    @staticmethod
    def _is_private(ip: str) -> bool:
        return ip.startswith((
            "10.", "192.168.",
            "172.16.", "172.17.", "172.18.", "172.19.",
            "172.20.", "172.21.", "172.22.", "172.23.",
            "172.24.", "172.25.", "172.26.", "172.27.",
            "172.28.", "172.29.", "172.30.", "172.31.",
        ))

    @staticmethod
    def _port_label(port: int) -> str:
        labels = {
            23: "Telnet", 135: "RPC", 137: "NetBIOS",
            138: "NetBIOS", 139: "NetBIOS", 445: "SMB", 3389: "RDP",
        }
        return labels.get(port, "unknown")

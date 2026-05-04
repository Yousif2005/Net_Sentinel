"""
Net_Sentinel - Packet Capture Engine
Real-time packet sniffing and raw data extraction using Scapy.
"""

import logging
import threading
from datetime import datetime
from typing import Callable, Optional

from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, DNS, Raw
from scapy.layers.http import HTTPRequest, HTTPResponse

logger = logging.getLogger("net_sentinel.capture")


class PacketCapture:
    """
    Core capture engine. Wraps Scapy's sniff() with a clean interface
    for attaching analysis callbacks and managing capture state.
    """

    def __init__(
        self,
        interface: str = None,
        bpf_filter: str = "",
        packet_callback: Optional[Callable] = None,
    ):
        self.interface = interface          # None => Scapy picks default
        self.bpf_filter = bpf_filter       # e.g. "tcp port 80"
        self.packet_callback = packet_callback
        self._stop_event = threading.Event()
        self._capture_thread: Optional[threading.Thread] = None
        self.packet_count = 0

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def start(self, blocking: bool = False) -> None:
        """Start packet capture. Non-blocking by default."""
        logger.info(
            "Starting capture on interface=%s filter='%s'",
            self.interface or "default",
            self.bpf_filter or "none",
        )
        self._stop_event.clear()

        if blocking:
            self._run_capture()
        else:
            self._capture_thread = threading.Thread(
                target=self._run_capture, daemon=True
            )
            self._capture_thread.start()

    def stop(self) -> None:
        """Signal the capture loop to terminate."""
        logger.info("Stop signal sent. Processed %d packets.", self.packet_count)
        self._stop_event.set()

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _run_capture(self) -> None:
        sniff(
            iface=self.interface,
            filter=self.bpf_filter,
            prn=self._handle_packet,
            store=False,
            stop_filter=lambda _: self._stop_event.is_set(),
        )

    def _handle_packet(self, pkt) -> None:
        self.packet_count += 1
        parsed = self._parse_packet(pkt)
        if parsed and self.packet_callback:
            self.packet_callback(parsed)

    def _parse_packet(self, pkt) -> Optional[dict]:
        """
        Extract a normalised dictionary from a raw Scapy packet.
        Returns None for packets that cannot be decoded.
        """
        if not pkt.haslayer(IP):
            return self._parse_arp(pkt) if pkt.haslayer(ARP) else None

        record = {
            "timestamp": datetime.utcnow().isoformat(),
            "src_ip": pkt[IP].src,
            "dst_ip": pkt[IP].dst,
            "ttl": pkt[IP].ttl,
            "length": len(pkt),
            "protocol": "UNKNOWN",
            "src_port": None,
            "dst_port": None,
            "flags": None,
            "payload_size": 0,
            "raw_summary": pkt.summary(),
        }

        if pkt.haslayer(TCP):
            record.update(self._parse_tcp(pkt))
        elif pkt.haslayer(UDP):
            record.update(self._parse_udp(pkt))
        elif pkt.haslayer(ICMP):
            record.update(self._parse_icmp(pkt))

        if pkt.haslayer(Raw):
            record["payload_size"] = len(pkt[Raw].load)

        return record

    def _parse_tcp(self, pkt) -> dict:
        tcp = pkt[TCP]
        flag_map = {
            "F": "FIN", "S": "SYN", "R": "RST",
            "P": "PSH", "A": "ACK", "U": "URG",
        }
        flags = [v for k, v in flag_map.items() if k in str(tcp.flags)]
        extra = {}
        if pkt.haslayer(HTTPRequest):
            req = pkt[HTTPRequest]
            extra["http_method"] = req.Method.decode(errors="ignore")
            extra["http_host"] = req.Host.decode(errors="ignore")
            extra["http_path"] = req.Path.decode(errors="ignore")
        return {
            "protocol": "TCP",
            "src_port": tcp.sport,
            "dst_port": tcp.dport,
            "flags": flags,
            **extra,
        }

    def _parse_udp(self, pkt) -> dict:
        udp = pkt[UDP]
        extra = {}
        if pkt.haslayer(DNS):
            dns = pkt[DNS]
            if dns.qd:
                extra["dns_query"] = dns.qd.qname.decode(errors="ignore")
        return {
            "protocol": "UDP",
            "src_port": udp.sport,
            "dst_port": udp.dport,
            **extra,
        }

    def _parse_icmp(self, pkt) -> dict:
        icmp = pkt[ICMP]
        return {
            "protocol": "ICMP",
            "icmp_type": icmp.type,
            "icmp_code": icmp.code,
        }

    def _parse_arp(self, pkt) -> dict:
        arp = pkt[ARP]
        return {
            "timestamp": datetime.utcnow().isoformat(),
            "protocol": "ARP",
            "src_ip": arp.psrc,
            "dst_ip": arp.pdst,
            "src_mac": arp.hwsrc,
            "dst_mac": arp.hwdst,
            "arp_op": "request" if arp.op == 1 else "reply",
            "length": len(pkt),
        }

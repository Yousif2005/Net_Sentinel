"""
Net_Sentinel - Main Orchestrator
Wires together capture, detection, and logging into a single runnable sentinel.
"""

import argparse
import logging
import signal
import sys
import time
from typing import Optional

from .capture import PacketCapture
from .detector import AnomalyDetector, Alert
from .alert_logger import AlertLogger

# ---------------------------------------------------------------------------
# Logging setup
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(name)s | %(levelname)s | %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
)
logger = logging.getLogger("net_sentinel.sentinel")


# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------

BANNER = r"""
  _   _      _     ____            _   _            _
 | \ | | ___| |_  / ___|  ___ _ _| |_(_)_ __   ___| |
 |  \| |/ _ \ __| \___ \ / _ \ '_| __| | '_ \ / _ \ |
 | |\  |  __/ |_   ___) |  __/ | | |_| | | | |  __/ |
 |_| \_|\___|\__| |____/ \___|_|  \__|_|_| |_|\___|_|

  Automated Network Intrusion Detection System  v1.0.0
  ─────────────────────────────────────────────────────
"""


# ---------------------------------------------------------------------------
# Core sentinel
# ---------------------------------------------------------------------------

class NetSentinel:
    """
    High-level entry point.  Compose a PacketCapture → AnomalyDetector → AlertLogger
    pipeline and run until interrupted.
    """

    def __init__(
        self,
        interface: Optional[str] = None,
        bpf_filter: str = "",
        log_dir: str = "logs",
        verbose: bool = False,
    ):
        self.alert_log: list[Alert] = []

        self.alert_logger = AlertLogger(log_dir=log_dir)
        self.detector = AnomalyDetector()
        self.detector.register_alert_callback(self._on_alert)

        self.capture = PacketCapture(
            interface=interface,
            bpf_filter=bpf_filter,
            packet_callback=self._on_packet,
        )

        if verbose:
            logging.getLogger("net_sentinel").setLevel(logging.DEBUG)

    # ------------------------------------------------------------------
    # Pipeline callbacks
    # ------------------------------------------------------------------

    def _on_packet(self, packet: dict) -> None:
        alerts = self.detector.analyse(packet)
        # alerts are already emitted through the callback chain

    def _on_alert(self, alert: Alert) -> None:
        self.alert_log.append(alert)
        self.alert_logger.log_alert(alert)

    # ------------------------------------------------------------------
    # Run / stop
    # ------------------------------------------------------------------

    def run(self) -> None:
        print(BANNER)
        logger.info("Net_Sentinel starting …")

        # Register graceful shutdown
        signal.signal(signal.SIGINT, self._handle_signal)
        signal.signal(signal.SIGTERM, self._handle_signal)

        self.capture.start(blocking=False)
        logger.info("Capture active. Press Ctrl-C to stop.")

        try:
            while True:
                time.sleep(5)
                self._print_stats()
        except SystemExit:
            pass
        finally:
            self._shutdown()

    def _print_stats(self) -> None:
        d = self.detector
        print(
            f"\r  Packets: {self.capture.packet_count:>7} | "
            f"Alerts: {d.total_alerts:>5} | "
            f"CRIT: {d.alerts_by_severity.get('CRITICAL', 0)} | "
            f"HIGH: {d.alerts_by_severity.get('HIGH', 0)} | "
            f"MED: {d.alerts_by_severity.get('MEDIUM', 0)} | "
            f"LOW: {d.alerts_by_severity.get('LOW', 0)}",
            end="", flush=True,
        )

    def _handle_signal(self, signum, frame) -> None:
        print()
        logger.info("Shutdown signal received.")
        raise SystemExit(0)

    def _shutdown(self) -> None:
        self.capture.stop()
        if self.alert_log:
            path = self.alert_logger.save_report(self.alert_log)
            logger.info("Final report: %s", path)
        logger.info(
            "Sentinel stopped. Processed %d packets, generated %d alerts.",
            self.capture.packet_count,
            self.detector.total_alerts,
        )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="net_sentinel",
        description="Net_Sentinel – Real-time network intrusion detection",
    )
    p.add_argument("-i", "--interface", default=None, help="Network interface (default: auto)")
    p.add_argument("-f", "--filter", default="", dest="bpf_filter",
                   help="BPF capture filter, e.g. 'tcp port 80'")
    p.add_argument("-l", "--log-dir", default="logs", help="Directory for alert logs")
    p.add_argument("-v", "--verbose", action="store_true", help="Enable debug output")
    return p.parse_args()


def main() -> None:
    args = parse_args()
    sentinel = NetSentinel(
        interface=args.interface,
        bpf_filter=args.bpf_filter,
        log_dir=args.log_dir,
        verbose=args.verbose,
    )
    sentinel.run()


if __name__ == "__main__":
    main()

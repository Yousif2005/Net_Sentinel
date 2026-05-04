"""
Net_Sentinel - Alert Logger & Reporter
Structured logging of alerts to JSON, CSV, and syslog-compatible formats.
"""

import csv
import json
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import List, Optional

from .detector import Alert, Severity

logger = logging.getLogger("net_sentinel.logger")


class AlertLogger:
    """
    Writes alerts to:
      - A rotating JSON-lines file  (one JSON object per line)
      - A CSV summary file
      - Python's standard logging (picked up by any configured handler)
    """

    COLOUR = {
        Severity.LOW:      "\033[94m",   # blue
        Severity.MEDIUM:   "\033[93m",   # yellow
        Severity.HIGH:     "\033[91m",   # red
        Severity.CRITICAL: "\033[95m",   # magenta
    }
    RESET = "\033[0m"

    def __init__(self, log_dir: str = "logs", enable_colour: bool = True):
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.enable_colour = enable_colour

        today = datetime.utcnow().strftime("%Y-%m-%d")
        self._jsonl_path = self.log_dir / f"alerts_{today}.jsonl"
        self._csv_path = self.log_dir / f"alerts_{today}.csv"

        self._csv_initialized = self._csv_path.exists()

    # ------------------------------------------------------------------
    # Public
    # ------------------------------------------------------------------

    def log_alert(self, alert: Alert) -> None:
        self._write_jsonl(alert)
        self._write_csv(alert)
        self._console_print(alert)

    def generate_report(self, alerts: List[Alert]) -> dict:
        """Return a summary dict suitable for JSON serialisation."""
        counts = {s.value: 0 for s in Severity}
        rule_hits: dict = {}
        src_ips: dict = {}

        for a in alerts:
            counts[a.severity.value] += 1
            rule_hits[a.rule_id] = rule_hits.get(a.rule_id, 0) + 1
            if a.src_ip:
                src_ips[a.src_ip] = src_ips.get(a.src_ip, 0) + 1

        top_sources = sorted(src_ips.items(), key=lambda x: x[1], reverse=True)[:10]

        return {
            "generated_at": datetime.utcnow().isoformat(),
            "total_alerts": len(alerts),
            "by_severity": counts,
            "top_rules": sorted(rule_hits.items(), key=lambda x: x[1], reverse=True),
            "top_source_ips": top_sources,
        }

    def save_report(self, alerts: List[Alert], path: Optional[str] = None) -> str:
        report = self.generate_report(alerts)
        out = Path(path or self.log_dir / "report.json")
        out.write_text(json.dumps(report, indent=2))
        logger.info("Report saved to %s", out)
        return str(out)

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _write_jsonl(self, alert: Alert) -> None:
        try:
            with self._jsonl_path.open("a") as fh:
                fh.write(json.dumps(alert.to_dict()) + "\n")
        except OSError as exc:
            logger.error("JSONL write error: %s", exc)

    def _write_csv(self, alert: Alert) -> None:
        fieldnames = [
            "timestamp", "rule_id", "severity", "description",
            "src_ip", "dst_ip", "protocol",
        ]
        try:
            with self._csv_path.open("a", newline="") as fh:
                writer = csv.DictWriter(fh, fieldnames=fieldnames, extrasaction="ignore")
                if not self._csv_initialized:
                    writer.writeheader()
                    self._csv_initialized = True
                writer.writerow(alert.to_dict())
        except OSError as exc:
            logger.error("CSV write error: %s", exc)

    def _console_print(self, alert: Alert) -> None:
        colour = self.COLOUR.get(alert.severity, "") if self.enable_colour else ""
        reset = self.RESET if self.enable_colour else ""
        ts = datetime.fromtimestamp(alert.timestamp).strftime("%H:%M:%S")
        print(
            f"{colour}[{ts}] [{alert.severity.value:8s}] "
            f"[{alert.rule_id}] {alert.description}{reset}"
        )

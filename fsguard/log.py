"""Logging for fsguard.

Two separate outputs:
  1. Normal log messages (info / warning / error) -> colored console + optional log file.
     These are for the admin watching the service.
  2. Alerts -> one JSON object per line in alerts.jsonl ("JSON Lines").
     These are the security events; the CLI and the tests read them back.
"""

from __future__ import annotations

import json
import logging
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

# ANSI escape codes: the terminal shows the text after them in color.
_COLORS = {
    logging.DEBUG: "\033[90m",     # grey
    logging.INFO: "\033[36m",      # cyan
    logging.WARNING: "\033[33m",   # yellow
    logging.ERROR: "\033[31m",     # red
    logging.CRITICAL: "\033[1;41m",  # bold on red background
}
_RESET = "\033[0m"


class _ColorFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        text = super().format(record)
        if sys.stderr.isatty():  # only color a real terminal, not a file or pipe
            return f"{_COLORS.get(record.levelno, '')}{text}{_RESET}"
        return text


def setup_logging(log_file: Path | None = None, level: int = logging.INFO) -> logging.Logger:
    """Configure the 'fsguard' logger once at startup and return it."""
    logger = logging.getLogger("fsguard")
    logger.setLevel(level)
    logger.handlers.clear()  # avoid duplicate lines if called twice

    fmt = "%(asctime)s [%(levelname)-7s] [%(threadName)s] %(message)s"

    console = logging.StreamHandler()
    console.setFormatter(_ColorFormatter(fmt, datefmt="%H:%M:%S"))
    logger.addHandler(console)

    if log_file:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setFormatter(logging.Formatter(fmt))
        logger.addHandler(file_handler)

    return logger


class AlertWriter:
    """Appends alerts to a JSON Lines file. Safe to call from many threads."""

    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._logger = logging.getLogger("fsguard")

    def alert(self, kind: str, severity: str, message: str, **details) -> dict:
        """Record one security event.

        kind     - short category, e.g. "malware", "policy", "ransomware"
        severity - "low" | "medium" | "high" | "critical"
        details  - any extra fields (file path, user, ip, score ...)
        """
        record = {
            "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "kind": kind,
            "severity": severity,
            "message": message,
            **details,
        }
        line = json.dumps(record, ensure_ascii=False, default=str)
        # The lock makes sure two worker threads never write half-lines into each other.
        with self._lock:
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")

        level = logging.CRITICAL if severity in ("high", "critical") else logging.WARNING
        self._logger.log(level, "ALERT [%s] %s %s", kind, message, details or "")
        return record

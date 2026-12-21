"""Load and validate the JSON configuration file.

The rest of the program never reads the JSON directly. It asks this module for a
`Config` object, so every setting has one name, one type and one default.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import time
from pathlib import Path


class ConfigError(Exception):
    """Raised when the config file is missing, is not valid JSON, or has bad values."""


@dataclass
class Config:
    # --- what to protect -------------------------------------------------
    watched_folders: list[Path]
    read_only_folders: list[Path] = field(default_factory=list)
    allowed_users: list[str] = field(default_factory=list)
    work_start: time = time(8, 0)
    work_end: time = time(18, 0)

    # --- where the service keeps its own files ---------------------------
    quarantine_dir: Path = Path("/var/lib/fsguard/quarantine")
    database_path: Path = Path("/var/lib/fsguard/baseline.db")
    alerts_file: Path = Path("/var/log/fsguard/alerts.jsonl")
    log_file: Path | None = None

    # --- malware scanning ------------------------------------------------
    clamd_host: str = "127.0.0.1"
    clamd_port: int = 3310
    scan_workers: int = 4

    # --- ransomware detection --------------------------------------------
    samba_audit_log: Path = Path("/var/log/samba/audit.log")
    window_seconds: int = 10
    score_threshold: int = 100
    canaries: bool = True

    # --- response + control (Step 5) ------------------------------------
    auto_response: bool = True
    reports_dir: Path = Path("/var/lib/fsguard/incidents")
    control_socket: Path = Path("/run/fsguard/fsguard.sock")

    def is_working_hours(self, t: time) -> bool:
        """True if time `t` falls inside the allowed working hours."""
        return self.work_start <= t <= self.work_end


def _parse_hhmm(text: str, name: str) -> time:
    try:
        hours, minutes = text.split(":")
        return time(int(hours), int(minutes))
    except (ValueError, AttributeError):
        raise ConfigError(f"{name} must look like 'HH:MM', got {text!r}") from None


def _p(value) -> Path:
    """Turn a config string into a Path; "~" means the user's home folder."""
    return Path(value).expanduser()


def load_config(path: str | Path) -> Config:
    """Read the JSON file at `path` and turn it into a Config object."""
    path = Path(path)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ConfigError(f"Config file not found: {path}") from None
    except json.JSONDecodeError as e:
        raise ConfigError(f"Config file {path} is not valid JSON: {e}") from None

    if not raw.get("watched_folders"):
        raise ConfigError("'watched_folders' must list at least one folder")

    hours = raw.get("working_hours", {})
    clamd = raw.get("clamd", {})
    ransom = raw.get("ransomware", {})

    cfg = Config(
        watched_folders=[_p(p) for p in raw["watched_folders"]],
        read_only_folders=[_p(p) for p in raw.get("read_only_folders", [])],
        allowed_users=list(raw.get("allowed_users", [])),
        work_start=_parse_hhmm(hours.get("start", "08:00"), "working_hours.start"),
        work_end=_parse_hhmm(hours.get("end", "18:00"), "working_hours.end"),
        quarantine_dir=_p(raw.get("quarantine_dir", Config.quarantine_dir)),
        database_path=_p(raw.get("database_path", Config.database_path)),
        alerts_file=_p(raw.get("alerts_file", Config.alerts_file)),
        log_file=_p(raw["log_file"]) if raw.get("log_file") else None,
        clamd_host=clamd.get("host", Config.clamd_host),
        clamd_port=int(clamd.get("port", Config.clamd_port)),
        scan_workers=int(raw.get("scan_workers", Config.scan_workers)),
        samba_audit_log=_p(raw.get("samba_audit_log", Config.samba_audit_log)),
        window_seconds=int(ransom.get("window_seconds", Config.window_seconds)),
        score_threshold=int(ransom.get("score_threshold", Config.score_threshold)),
        canaries=bool(ransom.get("canaries", Config.canaries)),
        auto_response=bool(ransom.get("auto_response", Config.auto_response)),
        reports_dir=_p(raw.get("reports_dir", Config.reports_dir)),
        control_socket=_p(raw.get("control_socket", Config.control_socket)),
    )

    if cfg.scan_workers < 1:
        raise ConfigError("'scan_workers' must be at least 1")
    if cfg.work_start >= cfg.work_end:
        raise ConfigError("working_hours.start must be before working_hours.end")
    return cfg

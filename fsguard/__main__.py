"""Entry point: `python -m fsguard --config config/config.json`.

Step 2: starts the file monitor; every finished file is scanned by ClamAV
and infected files are quarantined.
"""

import argparse
import sys
import time

from fsguard.config import ConfigError, load_config
from fsguard.log import AlertWriter, setup_logging
from fsguard.malware import MalwareGuard
from fsguard.monitor import FileEvent, FileMonitor
from fsguard.quarantine import Quarantine
from fsguard.scanner import ClamdClient


def main() -> int:
    parser = argparse.ArgumentParser(prog="fsguard", description="File server protection service")
    parser.add_argument("--config", default="config/config.json", help="path to the JSON config")
    parser.add_argument("--scan", action="store_true", help="also process all existing files at startup")
    args = parser.parse_args()

    try:
        cfg = load_config(args.config)
    except ConfigError as e:
        print(f"Config error: {e}", file=sys.stderr)
        return 2

    log = setup_logging(cfg.log_file)
    alerts = AlertWriter(cfg.alerts_file)
    log.info("Config loaded from %s", args.config)

    scanner = ClamdClient(cfg.clamd_host, cfg.clamd_port)
    if scanner.ping():
        log.info("clamd is reachable at %s:%d", cfg.clamd_host, cfg.clamd_port)
    else:
        log.error("clamd is NOT reachable at %s:%d - files will be reported as scan errors "
                  "until it is up", cfg.clamd_host, cfg.clamd_port)
    guard = MalwareGuard(scanner, Quarantine(cfg.quarantine_dir), alerts)

    def on_change(ev: FileEvent) -> None:
        if ev.kind == "moved":
            log.info("MOVED   %s -> %s", ev.path, ev.dest)
        else:
            log.info("%-7s %s", ev.kind.upper(), ev.path)

    monitor = FileMonitor(
        cfg.watched_folders,
        on_file_ready=guard.handle_file,
        on_change=on_change,
        workers=cfg.scan_workers,
        ignore_dirs=[cfg.quarantine_dir],
    )
    monitor.start()
    if args.scan:
        monitor.rescan()

    log.info("fsguard running. Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        log.info("Stopping...")
    finally:
        monitor.stop()
        log.info("Stopped. Stats: %s", monitor.stats)
    return 0


if __name__ == "__main__":
    sys.exit(main())

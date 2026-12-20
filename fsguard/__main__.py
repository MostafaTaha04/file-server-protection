"""Entry point: `python -m fsguard --config config/config.json`.

Pipeline for every finished file:  ClamAV scan -> (infected? quarantine)
                                   -> otherwise integrity check against the baseline + policy
Deleted / moved files go straight to the integrity check.
"""

import argparse
import sys
import time

from fsguard.config import ConfigError, load_config
from fsguard.log import AlertWriter, setup_logging
from fsguard.baseline import Baseline
from fsguard.integrity import IntegrityGuard, SelfActions
from fsguard.malware import MalwareGuard
from fsguard.monitor import FileEvent, FileMonitor
from fsguard.policy import Policy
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
    self_actions = SelfActions()
    malware = MalwareGuard(scanner, Quarantine(cfg.quarantine_dir), alerts, self_actions)
    integrity = IntegrityGuard(Baseline(cfg.database_path), Policy(cfg), alerts, self_actions)

    log.info("Checking the integrity baseline...")
    integrity.startup_check(cfg.watched_folders, skip=[cfg.quarantine_dir])

    def on_file_ready(path: str) -> None:
        quarantined = malware.handle_file(path)
        if not quarantined:
            integrity.handle_ready(path)

    def on_change(ev: FileEvent) -> None:
        integrity.handle_event(ev)

    monitor = FileMonitor(
        cfg.watched_folders,
        on_file_ready=on_file_ready,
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

"""The running service: builds every part and connects them.

    file events (monitor) ──► malware scan ──► quarantine
                         └──► integrity (baseline + policy) ──► ransomware score ──► response
    Samba audit log ─────────► who did it (user + IP) ───────┘
    control socket ◄──────── the CLI (status, quarantine, release, enable-user)
"""

from __future__ import annotations

import collections
import json
import logging
import time

from fsguard.baseline import Baseline
from fsguard.config import Config
from fsguard.control import ControlServer
from fsguard.integrity import IntegrityGuard, SelfActions
from fsguard.log import AlertWriter
from fsguard.malware import MalwareGuard
from fsguard.monitor import FileEvent, FileMonitor
from fsguard.policy import Policy
from fsguard.quarantine import Quarantine
from fsguard.recycle import recover as recover_files
from fsguard.ransomware import RansomwareDetector, plant_canaries
from fsguard.responder import SambaResponder
from fsguard.samba_audit import Attribution, AuditTailer
from fsguard.scanner import ClamdClient

log = logging.getLogger("fsguard")


class Service:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.started = time.time()
        self.alerts = AlertWriter(cfg.alerts_file)
        self.self_actions = SelfActions()

        self.scanner = ClamdClient(cfg.clamd_host, cfg.clamd_port)
        self.quarantine = Quarantine(cfg.quarantine_dir)
        self.attribution = None
        self.malware = MalwareGuard(self.scanner, self.quarantine, self.alerts, self.self_actions,
                                    who=lambda p: self.attribution.who(p) if self.attribution else None)

        self.responder = SambaResponder(self.alerts, cfg.reports_dir, enabled=cfg.auto_response)
        self.ransomware = RansomwareDetector(self.alerts, cfg.window_seconds, cfg.score_threshold,
                                             responder=self.responder.respond)

        self.attribution = self.tailer = None
        if cfg.samba_audit_log.exists():
            self.attribution = Attribution()
            self.tailer = AuditTailer(cfg.samba_audit_log, self.attribution.add)

        self.integrity = IntegrityGuard(
            Baseline(cfg.database_path), Policy(cfg), self.alerts, self.self_actions,
            on_change=self.ransomware.on_change,
            who=self.attribution.who if self.attribution else None)

        self.monitor = FileMonitor(cfg.watched_folders, on_file_ready=self._on_file_ready,
                                   on_change=self._on_change, workers=cfg.scan_workers,
                                   ignore_dirs=[cfg.quarantine_dir])
        self.control = ControlServer(cfg.control_socket, {
            "status": self.status,
            "quarantine": self.quarantine.list,
            "release": self.release,
            "enable_user": self.enable_user,
            "recover": self.recover,
            "rescan": self.monitor.rescan,
        })

    # ---- pipeline -------------------------------------------------------------
    def _on_file_ready(self, path: str) -> None:
        if not self.malware.handle_file(path):
            self.integrity.handle_ready(path)

    def _on_change(self, ev: FileEvent) -> None:
        self.integrity.handle_event(ev)

    # ---- lifecycle --------------------------------------------------------------
    def start(self, initial_scan: bool = False) -> None:
        cfg = self.cfg
        if self.scanner.ping():
            log.info("clamd is reachable at %s:%d", cfg.clamd_host, cfg.clamd_port)
        else:
            log.error("clamd is NOT reachable at %s:%d - files will be reported as scan errors "
                      "until it is up", cfg.clamd_host, cfg.clamd_port)
        if self.tailer:
            log.info("Reading Samba audit log %s", cfg.samba_audit_log)
        else:
            log.warning("Samba audit log %s not found: changes will have no user/IP",
                        cfg.samba_audit_log)
        if not cfg.auto_response:
            log.warning("Automatic response is OFF: ransomware will only be alerted")

        log.info("Checking the integrity baseline...")
        self.integrity.startup_check(cfg.watched_folders, skip=[cfg.quarantine_dir])

        if self.tailer:
            self.tailer.start()
        self.monitor.start()
        if cfg.canaries:
            self.ransomware.canaries = plant_canaries(cfg.watched_folders, self.self_actions)
            log.info("Canary files in place: %d", len(self.ransomware.canaries))
        if initial_scan:
            self.monitor.rescan()
        self.control.start()

    def stop(self) -> None:
        self.control.stop()
        self.monitor.stop()
        if self.tailer:
            self.tailer.stop()

    # ---- control commands -----------------------------------------------------
    def status(self) -> dict:
        counts = collections.Counter()
        try:
            with open(self.cfg.alerts_file, encoding="utf-8") as f:
                for line in f:
                    counts[json.loads(line).get("kind")] += 1
        except FileNotFoundError:
            pass
        return {
            "uptime_s": round(time.time() - self.started),
            "watching": [str(f) for f in self.cfg.watched_folders],
            "clamd": self.scanner.ping(),
            "samba_audit": bool(self.tailer),
            "auto_response": self.cfg.auto_response,
            "files": dict(self.monitor.stats),
            "baseline_files": self.integrity.baseline.count(),
            "quarantined": len(self.quarantine.list()),
            "alerts": dict(counts),
            "active_clients": self.ransomware.top_scores(),
            "threshold": self.cfg.score_threshold,
            "disabled_users": sorted(self.responder.disabled_users),
        }

    def release(self, item_id: str) -> str:
        # the restored file must not be judged as a new suspicious change
        meta = next((m for m in self.quarantine.list() if m["id"] == item_id), None)
        if meta:
            self.self_actions.expect(meta["original_path"])
        path = self.quarantine.release(item_id)
        self.alerts.alert("admin", "low", "Quarantined file released", path=str(path))
        return str(path)

    def recover(self, user: str) -> dict:
        out = recover_files(self.cfg.watched_folders, user)
        self.alerts.alert("admin", "low", f"Recovered {out['restored']} deleted files of '{user}' "
                          "from the recycle bin", user=user, restored=out["restored"])
        return out

    def enable_user(self, user: str) -> str:
        ok, out = self.responder.enable_user(user)
        if not ok:
            raise RuntimeError(out or "smbpasswd -e failed")
        self.alerts.alert("admin", "low", f"Samba account '{user}' enabled again", user=user)
        return out

"""Step 3c - Integrity guard: notice every change to a protected file and judge it.

For every event it:
  1. works out WHAT changed by comparing with the baseline
     (new file? content really changed? or just saved again with the same bytes?)
  2. asks the Policy whether the change is allowed
  3. raises an alert for each violation
  4. updates the baseline so the next change is compared with the new version

It also records the entropy jump (old -> new), which Step 4 uses for ransomware.
"""

from __future__ import annotations

import logging
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Callable

from fsguard.baseline import Baseline, FileInfo, fingerprint, in_recycle
from fsguard.log import AlertWriter
from fsguard.monitor import FileEvent
from fsguard.policy import Change, Policy

log = logging.getLogger("fsguard")


class SelfActions:
    """Remembers file operations done by fsguard itself (e.g. moving a file to
    quarantine, writing a notice file), so we don't raise alerts about ourselves."""

    def __init__(self, ttl: float = 30.0):
        self.ttl = ttl
        self._items: dict[str, float] = {}
        self._lock = threading.Lock()

    def expect(self, path: str | Path) -> None:
        with self._lock:
            self._items[str(path)] = time.monotonic()

    def consume(self, path: str) -> bool:
        """True (once) if `path` was registered recently."""
        with self._lock:
            t = self._items.pop(path, None)
            now = time.monotonic()
            for p in [p for p, t0 in self._items.items() if now - t0 > self.ttl]:
                del self._items[p]  # forget old entries
        return t is not None and now - t <= self.ttl


class IntegrityGuard:
    def __init__(
        self,
        baseline: Baseline,
        policy: Policy,
        alerts: AlertWriter,
        self_actions: SelfActions,
        on_change: Callable[[Change], None] | None = None,
        clock: Callable[[], datetime] = datetime.now,
        who: Callable[[str], object] | None = None,
    ):
        self.baseline = baseline
        self.policy = policy
        self.alerts = alerts
        self.self_actions = self_actions
        self.on_change = on_change    # Step 4 hooks the ransomware detector in here
        self.clock = clock
        self.who = who                # Step 4: path -> AuditEvent (user, ip) or None

    # ---- called by the monitor --------------------------------------------
    def handle_ready(self, path: str) -> None:
        """A file finished being written (created or modified)."""
        if in_recycle(path):
            return              # Samba recycle bin: deleted files, judged as deletes
        try:
            new = fingerprint(path)
        except OSError:
            return
        if self.self_actions.consume(path):
            self.baseline.put(path, new)   # our own file (e.g. notice): record, don't judge
            return
        old = self.baseline.get(path)
        if old is not None and old.sha256 == new.sha256:
            return  # saved again but the content is identical: nothing changed
        self.baseline.put(path, new)
        kind = "created" if old is None else "modified"
        self._judge(Change(kind, path, when=self.clock(),
                           old_entropy=old.entropy if old else None,
                           new_entropy=new.entropy),
                    old, new)

    def handle_event(self, ev: FileEvent) -> None:
        """Deleted / moved events (created is handled by handle_ready)."""
        if ev.kind == "moved" and in_recycle(ev.dest) and not in_recycle(ev.path):
            # Samba's recycle module turned a client's delete into a move into
            # the bin. For us it is still a delete (the audit log says unlinkat
            # for the ORIGINAL path, so attribution works on ev.path).
            ev = FileEvent("deleted", ev.path, time=ev.time)
        elif in_recycle(ev.path):
            if ev.kind == "moved" and not in_recycle(ev.dest):   # admin restored a file
                try:
                    self.baseline.put(ev.dest, fingerprint(ev.dest))
                except OSError:
                    pass
            return
        if ev.kind == "deleted":
            if self.self_actions.consume(ev.path):
                self.baseline.delete(ev.path)
                return
            old = self.baseline.delete(ev.path)
            self._judge(Change("deleted", ev.path, when=self.clock(),
                               old_entropy=old.entropy if old else None), old, None)
        elif ev.kind == "moved":
            old = self.baseline.rename(ev.path, ev.dest)
            try:
                new = fingerprint(ev.dest)
            except OSError:
                new = None
            self._judge(Change("moved", ev.path, dest=ev.dest, when=self.clock(),
                               old_entropy=old.entropy if old else None), old, new)
            if old and new and old.sha256 != new.sha256:
                # Ransomware often writes the encrypted bytes and renames right away,
                # so the "closed" event for the old name finds no file. Catch the
                # content change here instead.
                self.baseline.put(ev.dest, new)
                self._judge(Change("modified", ev.dest, when=self.clock(),
                                   old_entropy=old.entropy, new_entropy=new.entropy), old, new)
            elif new and not old:
                self.baseline.put(ev.dest, new)

    # ---- shared logic -----------------------------------------------------
    def _judge(self, change: Change, old: FileInfo | None, new: FileInfo | None) -> None:
        if self.who:
            ev = self.who(change.dest or change.path)
            if ev is not None:
                change.user, change.ip = ev.user, ev.ip
        log.info("CHANGE   %-8s %s%s%s", change.kind, change.path,
                 f" -> {change.dest}" if change.dest else "",
                 f"  by {change.user}@{change.ip}" if change.user else "")
        for v in self.policy.check(change):
            self.alerts.alert(
                "policy", v.severity, v.message, rule=v.rule, change=change.kind,
                path=change.path, dest=change.dest, user=change.user, ip=change.ip,
                old_sha256=old.sha256 if old else None, new_sha256=new.sha256 if new else None,
            )
        if self.on_change:
            self.on_change(change)

    # ---- startup ------------------------------------------------------------
    def startup_check(self, folders, skip=()) -> None:
        """First run: build the baseline. Later runs: report what changed while
        the service was not running (like a Tripwire check), then update."""
        if self.baseline.count() == 0:
            n = self.baseline.build(folders, skip)
            log.info("Baseline created: %d files recorded", n)
            return

        added, modified, removed = self.baseline.diff(folders, skip)
        for path, new in added:
            self.baseline.put(path, new)
        for path, _old, new in modified:
            self.baseline.put(path, new)
        for path, _old in removed:
            self.baseline.delete(path)

        total = len(added) + len(modified) + len(removed)
        log.info("Offline check: %d added, %d modified, %d removed",
                 len(added), len(modified), len(removed))
        for kind, items in (("created", [a[0] for a in added]),
                            ("modified", [m[0] for m in modified]),
                            ("deleted", [r[0] for r in removed])):
            for path in items:
                severity = "high" if self.policy.is_read_only(path) else "low"
                self.alerts.alert("integrity", severity,
                                  f"File {kind} while fsguard was not running",
                                  change=kind, path=path, offline=True)
        if total == 0:
            log.info("Offline check: no changes since last run")

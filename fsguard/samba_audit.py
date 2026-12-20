"""Step 4a - Read Samba's audit log to learn WHO changed each file.

inotify (Step 1) tells us WHAT changed, but not who did it: for the kernel,
every change on the share is made by the smbd process. Samba's `full_audit`
module logs every operation together with the client's user name and IP.
rsyslog writes those lines to a file, and we "tail" that file (like `tail -f`).

A line looks like this (prefix configured as %U|%I|%m in smb.conf):

  2026-12-20T15:22:00.85+00:00 srv smbd_audit: mallory|192.168.56.20|WIN10|renameat|ok|/srv/share/a.docx|/srv/share/a.docx.locked
                                               user    client IP     machine op      ok  arguments...

Operations we care about:
  openat|ok|w|<path>     a file opened for WRITING   ("r" = reading: ignored)
  pwrite_send|ok|<path>  data written to a file      (pwrite on older Samba)
  renameat|ok|<old>|<new>
  unlinkat|ok|<path>     a file deleted
"""

from __future__ import annotations

import logging
import os
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Callable

log = logging.getLogger("fsguard")

MARKER = "smbd_audit:"


@dataclass(frozen=True)
class AuditEvent:
    user: str
    ip: str
    machine: str
    op: str             # "write" | "rename" | "delete"
    path: str
    dest: str | None = None
    time: float = 0.0   # time.monotonic() when we read it


def parse_line(line: str, now: float | None = None) -> AuditEvent | None:
    """Turn one log line into an AuditEvent, or None if it's not interesting."""
    if MARKER not in line:
        return None
    fields = line.split(MARKER, 1)[1].strip().split("|")
    if len(fields) < 6:
        return None
    user, ip, machine, op, status, *args = fields
    if status != "ok":
        return None
    t = time.monotonic() if now is None else now

    if op == "openat":
        if len(args) >= 2 and args[0] == "w":
            return AuditEvent(user, ip, machine, "write", os.path.normpath(args[1]), time=t)
        return None                                   # opened only for reading
    if op in ("pwrite", "pwrite_send", "write"):
        return AuditEvent(user, ip, machine, "write", os.path.normpath(args[0]), time=t)
    if op in ("renameat", "rename") and len(args) >= 2:
        return AuditEvent(user, ip, machine, "rename", os.path.normpath(args[0]),
                          os.path.normpath(args[1]), time=t)
    if op in ("unlinkat", "unlink"):
        return AuditEvent(user, ip, machine, "delete", os.path.normpath(args[0]), time=t)
    return None


class Attribution:
    """Remembers, for each path, who touched it most recently (for ~60 s).

    The integrity guard asks `who(path)` when inotify reports a change.
    """

    def __init__(self, ttl: float = 60.0, max_items: int = 100_000):
        self.ttl, self.max_items = ttl, max_items
        self._by_path: OrderedDict[str, AuditEvent] = OrderedDict()
        self._cond = threading.Condition()

    def add(self, ev: AuditEvent) -> None:
        with self._cond:
            for p in (ev.path, ev.dest):
                if p:
                    self._by_path[p] = ev
                    self._by_path.move_to_end(p)
            while len(self._by_path) > self.max_items:
                self._by_path.popitem(last=False)     # forget the oldest
            self._cond.notify_all()

    def who(self, path: str, wait: float = 0.5) -> AuditEvent | None:
        """Who last touched `path`? Waits up to `wait` seconds, because the
        audit line can arrive a few milliseconds AFTER the inotify event."""
        path = os.path.normpath(path)
        deadline = time.monotonic() + wait
        with self._cond:
            while True:
                ev = self._by_path.get(path)
                if ev and time.monotonic() - ev.time <= self.ttl:
                    return ev
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                self._cond.wait(remaining)


class AuditTailer:
    """Follows the audit log file like `tail -F` and feeds every event to a callback."""

    def __init__(self, path: str, on_event: Callable[[AuditEvent], None], poll: float = 0.05):
        self.path, self.on_event, self.poll = str(path), on_event, poll
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="audit-tail", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2)

    def _open(self, from_end: bool):
        try:
            f = open(self.path, "r", encoding="utf-8", errors="replace")
        except FileNotFoundError:
            return None, None
        if from_end:
            f.seek(0, os.SEEK_END)    # only NEW lines matter, not old history
        return f, os.fstat(f.fileno()).st_ino

    def _run(self) -> None:
        f, inode = self._open(from_end=True)
        if f is None:
            log.warning("Samba audit log %s not found yet - waiting for it", self.path)
        buf = ""
        while not self._stop.is_set():
            if f is None:
                time.sleep(0.5)
                f, inode = self._open(from_end=False)
                continue
            chunk = f.readline()
            if chunk:
                buf += chunk
                if buf.endswith("\n"):        # only handle complete lines
                    ev = parse_line(buf)
                    buf = ""
                    if ev:
                        try:
                            self.on_event(ev)
                        except Exception:
                            log.exception("audit event handler failed")
                continue
            # No new data. Was the file rotated (new inode) or truncated?
            try:
                st = os.stat(self.path)
                if st.st_ino != inode or st.st_size < f.tell():
                    f.close()
                    f, inode = self._open(from_end=False)
                    continue
            except FileNotFoundError:
                pass
            time.sleep(self.poll)
        if f:
            f.close()

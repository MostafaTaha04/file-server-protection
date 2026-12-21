"""Step 4b - Ransomware detection: a risk score per client over a sliding window.

Ransomware on a file share looks like this: ONE client, in a few seconds,
rewrites MANY existing files with random-looking (encrypted) bytes, often
renames them to a new extension (.locked, .crypt ...) or deletes the originals.

Every change (from the integrity guard, with user + IP from the Samba audit log)
adds points to that client's score. Points older than `window_seconds` expire.
When the score passes `threshold`, we raise a critical alert and call the
responder (Step 5 will disconnect the client).

Why points instead of one rule? A single signal is weak (people DO rename and
delete files), but many of them together in 10 seconds is very unusual.

Points per change (tuned so ~5-8 encrypted files trigger the alarm with the
default threshold 100, while normal work stays far below):
  existing file overwritten ........................  2
  ...and its entropy jumped (e.g. 4.5 -> 7.9) ....... +10
  new file with encrypted-looking content .......... 3   (not for .zip/.jpg/... which are always ~8)
  rename ............................................ 2
  ...that changes the extension (a.docx -> a.docx.locked) +6
  delete ............................................ 2
  canary (bait) file touched ........................ = threshold (instant alarm)
"""

from __future__ import annotations

import logging
import os
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from fsguard.log import AlertWriter
from fsguard.policy import Change

log = logging.getLogger("fsguard")

# File types that are ALWAYS high-entropy because they are compressed.
COMPRESSED_EXT = {
    ".zip", ".gz", ".7z", ".rar", ".bz2", ".xz", ".jpg", ".jpeg", ".png", ".gif", ".webp",
    ".mp3", ".mp4", ".mkv", ".avi", ".mov", ".pdf", ".docx", ".xlsx", ".pptx", ".odt",
}
ENTROPY_JUMP = 2.0       # bits/byte increase that counts as "became encrypted"
ENCRYPTED_LEVEL = 7.5    # absolute entropy that looks encrypted

CANARY_NAMES = ("!000_Budget_2026.xlsx", "zzz_Employee_Records.docx")
CANARY_TEXT = ("This file is part of the file server protection system.\n"
               "Please do not open, move or delete it.\n") * 50


@dataclass(frozen=True)
class Signal:
    time: float
    points: int
    reason: str
    path: str


class RansomwareDetector:
    def __init__(
        self,
        alerts: AlertWriter,
        window_seconds: float = 10,
        threshold: int = 100,
        responder: Callable[..., object] | None = None,
        canaries: set[str] | None = None,
        clock: Callable[[], float] = time.monotonic,
        cooldown: float = 60,
    ):
        self.alerts = alerts
        self.window = window_seconds
        self.threshold = threshold
        self.responder = responder
        self.canaries = {os.path.normpath(c) for c in (canaries or set())}
        self.clock = clock
        self.cooldown = cooldown
        self._signals: dict[tuple, deque[Signal]] = defaultdict(deque)
        self._last_alarm: dict[tuple, float] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------ scoring
    def points_for(self, ch: Change) -> list[tuple[int, str]]:
        """Pure function: which signals does this one change produce?"""
        out: list[tuple[int, str]] = []
        paths = [os.path.normpath(p) for p in (ch.path, ch.dest) if p]
        if any(p in self.canaries for p in paths):
            return [(self.threshold, "canary file touched")]

        ext = Path(ch.dest or ch.path).suffix.lower()
        if ch.kind == "modified":
            out.append((2, "existing file overwritten"))
            if (ch.old_entropy is not None and ch.new_entropy is not None
                    and ch.new_entropy - ch.old_entropy >= ENTROPY_JUMP
                    and ch.new_entropy >= ENCRYPTED_LEVEL - 0.5):
                out.append((10, f"entropy jump {ch.old_entropy:.1f} -> {ch.new_entropy:.1f}"))
        elif ch.kind == "created":
            if (ch.new_entropy or 0) >= ENCRYPTED_LEVEL and ext not in COMPRESSED_EXT:
                out.append((3, f"new file looks encrypted (entropy {ch.new_entropy:.1f})"))
        elif ch.kind == "moved":
            out.append((2, "rename"))
            if ch.dest and Path(ch.path).suffix.lower() != Path(ch.dest).suffix.lower():
                out.append((6, f"extension changed to '{Path(ch.dest).suffix}'"))
        elif ch.kind == "deleted":
            out.append((2, "delete"))
        return out

    def top_scores(self, n: int = 5) -> list[dict]:
        """Current scores of the most active clients (for `fsguard status`)."""
        now = self.clock()
        with self._lock:
            rows = [(self._score_locked(k, now), k) for k in list(self._signals)]
        rows = [r for r in rows if r[0] > 0]
        rows.sort(reverse=True, key=lambda r: r[0])
        return [{"user": k[0], "ip": k[1], "score": sc} for sc, k in rows[:n]]

    def score(self, user: str | None, ip: str | None) -> int:
        with self._lock:
            return self._score_locked((user, ip), self.clock())

    def _score_locked(self, key, now) -> int:
        q = self._signals[key]
        while q and now - q[0].time > self.window:
            q.popleft()                       # expire points older than the window
        return sum(s.points for s in q)

    # ------------------------------------------------------------- input
    def on_change(self, ch: Change) -> None:
        signals = self.points_for(ch)
        if not signals:
            return
        key = (ch.user, ch.ip)
        now = self.clock()
        target = ch.dest or ch.path
        with self._lock:
            self._score_locked(key, now)               # drop expired points first
            # The same signal on the same file counts ONCE per window: Word's
            # autosave rewrites one file again and again, ransomware touches
            # each file once. Without this a busy normal user climbs to the alarm.
            seen = {(s.reason, s.path) for s in self._signals[key]}
            for pts, reason in signals:
                if (reason, target) not in seen:
                    self._signals[key].append(Signal(now, pts, reason, target))
            score = self._score_locked(key, now)
            fire = (score >= self.threshold
                    and now - self._last_alarm.get(key, -1e9) > self.cooldown)
            if fire:
                self._last_alarm[key] = now
                evidence = list(self._signals[key])
        if fire:
            self._alarm(ch.user, ch.ip, score, evidence)

    def _alarm(self, user, ip, score, evidence: list[Signal]) -> None:
        reasons: dict[str, int] = defaultdict(int)
        for s in evidence:
            reasons[s.reason.split(" ")[0] if s.reason.startswith("entropy") else s.reason] += 1
        files = sorted({s.path for s in evidence})
        self.alerts.alert(
            "ransomware", "critical",
            f"Ransomware-like activity by {user or 'unknown user'} from {ip or 'unknown IP'} "
            f"(score {score} in {self.window:g}s)",
            user=user, ip=ip, score=score, threshold=self.threshold,
            signals=dict(reasons), files_affected=len(files), sample_files=files[:10],
        )
        if self.responder:
            try:
                self.responder(user, ip, score, {"signals": dict(reasons),
                                                 "files_affected": len(files),
                                                 "sample_files": files[:10]})
            except Exception:
                log.exception("responder failed")


def plant_canaries(folders, self_actions=None) -> set[str]:
    """Create bait files in each watched folder and its direct subfolders (if missing). Real users never
    touch them, so any change to one is an almost certain sign of ransomware.
    Names start with '!000' and 'zzz' so they are hit early whether the
    ransomware walks the folder A->Z or Z->A."""
    planted = set()
    targets = []
    for folder in folders:
        folder = Path(folder)
        targets.append(folder)
        if folder.is_dir():
            targets += [d for d in folder.iterdir() if d.is_dir() and not d.name.startswith(".")]
    for folder in targets:
        for name in CANARY_NAMES:
            p = Path(folder) / name
            if not p.exists():
                if self_actions:
                    self_actions.expect(str(p))
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(CANARY_TEXT, encoding="utf-8")
            planted.add(os.path.normpath(str(p)))
    return planted

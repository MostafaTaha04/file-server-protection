"""Step 3b - Policy: which changes are NOT allowed.

The rules come from the JSON config:
  * read_only_folders - nobody may create/modify/delete/rename anything there
  * working_hours     - changes outside these hours are suspicious
  * allowed_users     - only these Samba users may change files
                        (the user is known from Step 4, via the Samba audit log)

`check()` is a pure function: it takes a Change and returns a list of
Violations, without touching disk or network. That makes it trivial to unit-test.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from fsguard.config import Config


@dataclass
class Change:
    kind: str                       # "created" | "modified" | "deleted" | "moved"
    path: str
    dest: str | None = None         # for "moved"
    when: datetime = field(default_factory=datetime.now)
    user: str | None = None         # Samba user, when known (Step 4)
    ip: str | None = None
    old_entropy: float | None = None
    new_entropy: float | None = None


@dataclass(frozen=True)
class Violation:
    rule: str        # "read_only" | "after_hours" | "unknown_user"
    severity: str    # "medium" | "high"
    message: str


def _inside(path: str, folder: Path) -> bool:
    try:
        Path(path).resolve().relative_to(folder.resolve())
        return True
    except ValueError:
        return False


class Policy:
    def __init__(self, cfg: Config):
        self.read_only = cfg.read_only_folders
        self.allowed_users = set(cfg.allowed_users)
        self.cfg = cfg

    def is_read_only(self, path: str) -> bool:
        return any(_inside(path, f) for f in self.read_only)

    def check(self, change: Change) -> list[Violation]:
        out: list[Violation] = []
        paths = [change.path] + ([change.dest] if change.dest else [])

        if any(self.is_read_only(p) for p in paths):
            out.append(Violation("read_only", "high",
                                 f"File {change.kind} in a read-only folder"))

        if not self.cfg.is_working_hours(change.when.time()):
            out.append(Violation("after_hours", "medium",
                                 f"File {change.kind} outside working hours "
                                 f"({self.cfg.work_start:%H:%M}-{self.cfg.work_end:%H:%M})"))

        if change.user and self.allowed_users and change.user not in self.allowed_users:
            out.append(Violation("unknown_user", "high",
                                 f"File {change.kind} by user '{change.user}' who is not allowed"))
        return out

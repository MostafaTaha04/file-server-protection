"""Step 3a - The integrity baseline: what every protected file looked like.

Like Tripwire / AIDE: we store a "fingerprint" of each file in SQLite.
When the file changes, we compare the new fingerprint with the stored one.

Table `files`:
    path        TEXT PRIMARY KEY
    sha256      TEXT      - changes if even one bit of the file changes
    size        INTEGER
    entropy     REAL      - randomness of the first 64 KB (see entropy.py)
    mtime       REAL      - last modification time
    updated_at  REAL      - when WE last recorded it
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator

from fsguard.entropy import file_entropy


@dataclass(frozen=True)
class FileInfo:
    sha256: str
    size: int
    entropy: float
    mtime: float


def fingerprint(path: str) -> FileInfo:
    """Read a file and compute its fingerprint."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    st = os.stat(path)
    return FileInfo(h.hexdigest(), st.st_size, round(file_entropy(path), 4), st.st_mtime)


# Samba's recycle bin (vfs_recycle). A delete on the share becomes a move into
# this folder, so deleted files can be recovered. Not part of the baseline.
RECYCLE_DIR = ".recycle"


def in_recycle(path: str | None) -> bool:
    return bool(path) and RECYCLE_DIR in Path(path).parts


def iter_files(folders: Iterable[Path], skip: Iterable[Path] = ()) -> Iterator[str]:
    skip = [str(Path(s).resolve()) for s in skip]
    for folder in folders:
        for root, dirs, files in os.walk(Path(folder).resolve()):
            dirs[:] = [d for d in dirs if os.path.join(root, d) not in skip and d != RECYCLE_DIR]
            for name in files:
                yield os.path.join(root, name)


class Baseline:
    def __init__(self, db_path: str | Path):
        db_path = Path(db_path)
        if str(db_path) != ":memory:":
            db_path.parent.mkdir(parents=True, exist_ok=True)
        # One connection shared by all worker threads, guarded by a lock.
        # (sqlite3 objects refuse other threads unless check_same_thread=False.)
        self._db = sqlite3.connect(str(db_path), check_same_thread=False)
        self._lock = threading.Lock()
        with self._lock, self._db:
            self._db.execute("""
                CREATE TABLE IF NOT EXISTS files (
                    path TEXT PRIMARY KEY, sha256 TEXT NOT NULL, size INTEGER NOT NULL,
                    entropy REAL NOT NULL, mtime REAL NOT NULL, updated_at REAL NOT NULL)""")

    # ---------------------------------------------------------------- basic ops
    def get(self, path: str) -> FileInfo | None:
        with self._lock:
            row = self._db.execute(
                "SELECT sha256, size, entropy, mtime FROM files WHERE path = ?", (path,)).fetchone()
        return FileInfo(*row) if row else None

    def put(self, path: str, info: FileInfo) -> None:
        with self._lock, self._db:   # "with self._db" = commit, or rollback on error
            self._db.execute(
                "INSERT OR REPLACE INTO files VALUES (?, ?, ?, ?, ?, ?)",
                (path, info.sha256, info.size, info.entropy, info.mtime, time.time()))

    def delete(self, path: str) -> FileInfo | None:
        old = self.get(path)
        with self._lock, self._db:
            self._db.execute("DELETE FROM files WHERE path = ?", (path,))
        return old

    def rename(self, old_path: str, new_path: str) -> FileInfo | None:
        old = self.get(old_path)
        if old:
            with self._lock, self._db:
                self._db.execute("DELETE FROM files WHERE path = ?", (new_path,))
                self._db.execute("UPDATE files SET path = ? WHERE path = ?", (new_path, old_path))
        return old

    def count(self) -> int:
        with self._lock:
            return self._db.execute("SELECT COUNT(*) FROM files").fetchone()[0]

    def all_paths(self) -> set[str]:
        with self._lock:
            return {r[0] for r in self._db.execute("SELECT path FROM files")}

    # -------------------------------------------------------- whole-tree ops
    def build(self, folders: Iterable[Path], skip: Iterable[Path] = ()) -> int:
        """Record every file in the folders (first run). Returns how many."""
        n = 0
        for path in iter_files(folders, skip):
            try:
                self.put(path, fingerprint(path))
                n += 1
            except OSError:
                pass
        return n

    def diff(self, folders: Iterable[Path], skip: Iterable[Path] = ()):
        """Compare the disk with the baseline (e.g. after the service was off).

        Returns three lists: added paths, modified (path, old, new), removed (path, old).
        """
        added, modified = [], []
        seen = set()
        for path in iter_files(folders, skip):
            seen.add(path)
            try:
                new = fingerprint(path)
            except OSError:
                continue
            old = self.get(path)
            if old is None:
                added.append((path, new))
            elif old.sha256 != new.sha256:
                modified.append((path, old, new))
        removed = [(p, self.get(p)) for p in self.all_paths() - seen]
        return added, modified, removed

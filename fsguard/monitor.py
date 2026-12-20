"""Step 1 - File event monitoring.

How it works (three layers, each in its own thread(s)):

    watchdog observer thread          dispatcher thread            4 worker threads
    ------------------------          -----------------            ----------------
    inotify tells us "file X    -->   decides WHEN a file    -->   do the slow work
    was closed / moved / ..."  queue  is ready and makes sure       (scan, hash ...)
    We only put a small event         it is not processed
    in the queue and return.          twice at the same time.

Why so many layers?
  * The observer must return quickly. If it blocks while a file is being scanned,
    inotify's kernel queue fills up and events get LOST.
  * Scanning is slow (network call to ClamAV), so it happens in a thread pool.
  * The dispatcher is the single place that owns the bookkeeping (which files are
    being processed right now), so there are no race conditions on it.

"When is a file ready?"
  * Linux: inotify sends IN_CLOSE_WRITE when the writer closes the file. watchdog
    calls on_closed(). That is the exact moment the upload is finished.
  * Windows/macOS have no such event. As a fallback (only for development) we
    watch on_created/on_modified and call a file ready once it has been quiet
    (no new writes) for `settle_seconds`. This is called "debouncing".
"""

from __future__ import annotations

import logging
import os
import queue
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

log = logging.getLogger("fsguard")

HAS_CLOSE_EVENTS = sys.platform.startswith("linux")


@dataclass(frozen=True)
class FileEvent:
    """One thing that happened in a watched folder."""
    kind: str               # "closed" | "written" | "created" | "moved" | "deleted" | "rescan"
    path: str               # the file (for "moved": the OLD path)
    dest: str | None = None  # only for "moved": the NEW path
    time: float = 0.0


# Callback types:
#   on_file_ready(path)    -> called in a worker thread when a file should be scanned
#   on_change(event)       -> called in a worker thread for every created/moved/deleted
FileReadyCallback = Callable[[str], None]
ChangeCallback = Callable[[FileEvent], None]


class _Handler(FileSystemEventHandler):
    """Receives events from watchdog. Its only job: put them in the queue, fast."""

    def __init__(self, events: "queue.Queue[FileEvent]"):
        self.events = events

    def _put(self, kind: str, path, dest=None) -> None:
        self.events.put(FileEvent(kind, os.fsdecode(path),
                                  os.fsdecode(dest) if dest else None, time.monotonic()))

    def on_closed(self, event: FileSystemEvent) -> None:      # Linux only: IN_CLOSE_WRITE
        if not event.is_directory and HAS_CLOSE_EVENTS:
            self._put("closed", event.src_path)

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._put("created", event.src_path)
            if not HAS_CLOSE_EVENTS:
                self._put("written", event.src_path)

    def on_modified(self, event: FileSystemEvent) -> None:
        # On Linux we ignore "modified": it fires many times during ONE upload
        # (once per write() call). on_closed fires once, at the end.
        if not event.is_directory and not HAS_CLOSE_EVENTS:
            self._put("written", event.src_path)

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._put("moved", event.src_path, event.dest_path)

    def on_deleted(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._put("deleted", event.src_path)


class FileMonitor:
    """Watches folders and calls `on_file_ready(path)` once per finished file."""

    def __init__(
        self,
        folders: Iterable[str | Path],
        on_file_ready: FileReadyCallback,
        on_change: ChangeCallback | None = None,
        workers: int = 4,
        settle_seconds: float = 1.0,
        ignore_dirs: Iterable[str | Path] = (),
    ):
        self.folders = [Path(f).resolve() for f in folders]
        self.on_file_ready = on_file_ready
        self.on_change = on_change
        self.settle_seconds = settle_seconds
        self.ignore_dirs = [str(Path(d).resolve()) for d in ignore_dirs]

        self._events: "queue.Queue[FileEvent]" = queue.Queue()
        self._pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="worker")
        self._observer = Observer()
        self._dispatcher = threading.Thread(target=self._dispatch_loop, name="dispatcher", daemon=True)
        self._stop = threading.Event()

        # --- bookkeeping, protected by _lock -------------------------------
        self._lock = threading.Condition()
        self._in_progress: set[str] = set()    # files a worker is handling right now
        self._dirty: set[str] = set()          # changed AGAIN while in progress -> redo once
        self._pending_writes: dict[str, float] = {}  # fallback mode: path -> last write time
        self._busy_tasks = 0                   # tasks submitted to the pool, not finished

        # --- statistics (useful for the 1,000-file test and the CLI 'status') --
        self.stats = {"events": 0, "ready": 0, "processed": 0, "errors": 0}

    # ------------------------------------------------------------------ control
    def start(self) -> None:
        handler = _Handler(self._events)
        for folder in self.folders:
            folder.mkdir(parents=True, exist_ok=True)
            self._observer.schedule(handler, str(folder), recursive=True)
            log.info("Watching %s", folder)
        if not HAS_CLOSE_EVENTS:
            log.warning("No close-write events on this OS: using %.1fs debounce fallback "
                        "(fine for development, use Linux for the real server)", self.settle_seconds)
        self._observer.start()
        self._dispatcher.start()

    def stop(self) -> None:
        self._observer.stop()
        self._observer.join()
        self._stop.set()
        self._dispatcher.join()
        self._pool.shutdown(wait=True)

    def rescan(self) -> int:
        """Queue every existing file for processing.

        Used for the startup scan, and after an inotify queue overflow (when the
        kernel dropped events we can no longer trust that we saw everything).
        """
        count = 0
        for folder in self.folders:
            for root, _dirs, files in os.walk(folder):
                for name in files:
                    self._events.put(FileEvent("rescan", os.path.join(root, name), time=time.monotonic()))
                    count += 1
        log.info("Rescan queued %d files", count)
        return count

    def wait_idle(self, timeout: float = 30.0, quiet: float = 0.5) -> bool:
        """Block until everything is processed and no new event arrived for `quiet` s.

        The quiet period matters: the kernel delivers events a few milliseconds
        AFTER the file operation, so "the queue is empty" right after writing a
        file does not yet mean "done". (Used by the tests.)
        """
        deadline = time.monotonic() + timeout
        idle_since = None
        while time.monotonic() < deadline:
            with self._lock:
                idle = (self._events.empty() and not self._in_progress
                        and not self._pending_writes and self._busy_tasks == 0)
                seen = self.stats["events"]
            if idle:
                if idle_since is None or seen != idle_events:
                    idle_since, idle_events = time.monotonic(), seen
                elif time.monotonic() - idle_since >= quiet:
                    return True
            else:
                idle_since = None
            time.sleep(0.05)
        return False

    # ------------------------------------------------------------ dispatcher
    def _ignored(self, path: str) -> bool:
        return any(path == d or path.startswith(d + os.sep) for d in self.ignore_dirs)

    def _dispatch_loop(self) -> None:
        while not self._stop.is_set():
            try:
                ev = self._events.get(timeout=0.1)
            except queue.Empty:
                ev = None

            if ev is not None:
                self.stats["events"] += 1
                self._handle(ev)
            self._flush_settled_writes()

    def _handle(self, ev: FileEvent) -> None:
        path = ev.dest if ev.kind == "moved" else ev.path
        if self._ignored(path):
            return

        if ev.kind in ("created", "deleted") and self.on_change:
            self._submit(self._run_change, ev)

        if ev.kind in ("closed", "rescan"):
            self._file_ready(ev.path)
        elif ev.kind == "moved":
            # A file renamed INTO place (e.g. "upload.tmp" -> "report.pdf") is a
            # finished file with a new name: it must be scanned under that name.
            # The rename itself is reported first, in the SAME worker, so the
            # change detector always sees "renamed" before "new content".
            self._file_ready(ev.dest, before=ev)
        elif ev.kind == "written":
            with self._lock:
                self._pending_writes[ev.path] = ev.time
        elif ev.kind == "deleted":
            with self._lock:
                self._pending_writes.pop(ev.path, None)

    def _flush_settled_writes(self) -> None:
        """Fallback mode: files with no new writes for settle_seconds are ready."""
        if not self._pending_writes:
            return
        now = time.monotonic()
        with self._lock:
            settled = [p for p, t in self._pending_writes.items() if now - t >= self.settle_seconds]
            for p in settled:
                del self._pending_writes[p]
        for p in settled:
            self._file_ready(p)

    def _file_ready(self, path: str, before: FileEvent | None = None) -> None:
        with self._lock:
            busy = path in self._in_progress
            if busy:
                # A worker is already on it, but the file changed again. Remember
                # that; when the worker finishes we process it ONE more time.
                self._dirty.add(path)
            else:
                self._in_progress.add(path)
        if busy:
            if before is not None and self.on_change:
                self._submit(self._run_change, before)
            return
        self.stats["ready"] += 1
        self._submit(self._run_ready, (path, before))

    # --------------------------------------------------------------- workers
    def _submit(self, fn, arg) -> None:
        with self._lock:
            self._busy_tasks += 1
        self._pool.submit(fn, arg)

    def _count(self, key: str) -> None:
        # "x += 1" is NOT atomic across threads (read, add, write), so lock it.
        with self._lock:
            self.stats[key] += 1

    def _task_done(self) -> None:
        with self._lock:
            self._busy_tasks -= 1

    def _run_ready(self, job) -> None:
        path, before = job
        try:
            if before is not None and self.on_change:
                try:
                    self.on_change(before)
                except Exception:
                    self._count("errors")
                    log.exception("Error in change handler for %s", before)
            if os.path.isfile(path):          # it may have been deleted/moved already
                self.on_file_ready(path)
                self._count("processed")
        except Exception:
            self._count("errors")
            log.exception("Error while processing %s", path)
        finally:
            with self._lock:
                self._in_progress.discard(path)
                again = path in self._dirty
                self._dirty.discard(path)
            if again:
                self._file_ready(path)
            self._task_done()

    def _run_change(self, ev: FileEvent) -> None:
        try:
            self.on_change(ev)
        except Exception:
            self._count("errors")
            log.exception("Error in change handler for %s", ev)
        finally:
            self._task_done()

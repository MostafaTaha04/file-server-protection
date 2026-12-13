"""Tests for the file monitor. They use a real watchdog observer on a temp folder."""

import collections
import os
import threading
import time

import pytest

from fsguard.monitor import HAS_CLOSE_EVENTS, FileMonitor


class Recorder:
    """Collects the callbacks so the tests can check them."""

    def __init__(self, delay: float = 0.0):
        self.delay = delay
        self.ready = collections.Counter()  # path -> how many times it was processed
        self.changes = []
        self.lock = threading.Lock()

    def on_file_ready(self, path):
        time.sleep(self.delay)
        with self.lock:
            self.ready[path] += 1

    def on_change(self, ev):
        with self.lock:
            self.changes.append(ev)


@pytest.fixture
def make_monitor(tmp_path):
    monitors = []

    def _make(delay=0.0, **kw):
        rec = Recorder(delay)
        mon = FileMonitor([tmp_path], rec.on_file_ready, rec.on_change,
                          settle_seconds=0.3, **kw)
        mon.start()
        time.sleep(0.2)  # give the observer time to set up its watches
        monitors.append(mon)
        return mon, rec

    yield _make
    for m in monitors:
        m.stop()


def test_new_file_is_processed_once(tmp_path, make_monitor):
    mon, rec = make_monitor()
    f = tmp_path / "hello.txt"
    with open(f, "w") as fh:          # many small writes, like a real upload
        for i in range(100):
            fh.write(f"line {i}\n")
    assert mon.wait_idle(10)
    assert rec.ready[str(f)] == 1


def test_burst_of_1000_files_each_processed_exactly_once(tmp_path, make_monitor):
    mon, rec = make_monitor()
    paths = []
    for i in range(1000):
        p = tmp_path / f"file_{i:04}.txt"
        p.write_text(f"content {i}")
        paths.append(str(p))
    time.sleep(0.5)
    assert mon.wait_idle(60)
    missing = [p for p in paths if rec.ready[p] == 0]
    duplicated = [p for p in paths if rec.ready[p] > 1]
    assert not missing, f"{len(missing)} files were never processed"
    assert not duplicated, f"{len(duplicated)} files were processed more than once"


def test_file_changed_while_in_progress_is_redone_once(tmp_path, make_monitor):
    # The worker is slow (0.5 s). We close the file 3 more times while it is busy.
    # Expected: the first run + exactly ONE redo, not 4 runs.
    mon, rec = make_monitor(delay=0.5)
    f = tmp_path / "busy.txt"
    f.write_text("v1")
    time.sleep(0.4 if not HAS_CLOSE_EVENTS else 0.1)
    for v in range(2, 5):
        f.write_text(f"v{v}")
        time.sleep(0.05)
    assert mon.wait_idle(10)
    assert rec.ready[str(f)] == 2


def test_rename_into_place_is_processed_under_new_name(tmp_path, make_monitor):
    tmp = tmp_path / "upload.tmp"
    tmp.write_text("data")              # written BEFORE the monitor starts
    mon, rec = make_monitor()
    final = tmp_path / "report.pdf"
    os.rename(tmp, final)
    assert mon.wait_idle(10)
    assert rec.ready[str(final)] == 1
    assert any(e.kind == "moved" and e.dest == str(final) for e in rec.changes)


def test_delete_is_reported(tmp_path, make_monitor):
    f = tmp_path / "old.txt"
    f.write_text("x")
    mon, rec = make_monitor()
    f.unlink()
    assert mon.wait_idle(10)
    assert any(e.kind == "deleted" and e.path == str(f) for e in rec.changes)


def test_rescan_processes_existing_files(tmp_path, make_monitor):
    for i in range(20):
        (tmp_path / f"existing_{i}.txt").write_text("x")
    mon, rec = make_monitor()
    assert mon.rescan() == 20
    assert mon.wait_idle(10)
    assert sum(rec.ready.values()) == 20


def test_ignored_folder_is_skipped(tmp_path, make_monitor):
    q = tmp_path / "quarantine"
    q.mkdir()
    mon, rec = make_monitor(ignore_dirs=[q])
    (q / "bad.infected").write_text("x")
    (tmp_path / "good.txt").write_text("x")
    assert mon.wait_idle(10)
    assert rec.ready[str(tmp_path / "good.txt")] == 1
    assert rec.ready[str(q / "bad.infected")] == 0

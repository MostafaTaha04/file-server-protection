import json
import os
from datetime import datetime

import pytest

from fsguard.baseline import Baseline
from fsguard.config import load_config
from fsguard.integrity import IntegrityGuard, SelfActions
from fsguard.log import AlertWriter
from fsguard.monitor import FileEvent
from fsguard.policy import Policy

NOON = datetime(2026, 12, 14, 12, 0)
NIGHT = datetime(2026, 12, 14, 3, 0)


@pytest.fixture
def env(tmp_path):
    share = tmp_path / "share"
    (share / "protected").mkdir(parents=True)
    cfg_file = tmp_path / "c.json"
    cfg_file.write_text(json.dumps({
        "watched_folders": [str(share)],
        "read_only_folders": [str(share / "protected")],
    }))
    cfg = load_config(cfg_file)
    clock = {"now": NOON}
    changes = []
    guard = IntegrityGuard(Baseline(tmp_path / "b.db"), Policy(cfg),
                           AlertWriter(tmp_path / "alerts.jsonl"), SelfActions(),
                           on_change=changes.append, clock=lambda: clock["now"])

    def alerts():
        f = tmp_path / "alerts.jsonl"
        return [json.loads(l) for l in f.read_text().splitlines()] if f.exists() else []

    return guard, share, clock, alerts, changes


def test_normal_editing_session_gives_zero_alerts(env):
    guard, share, clock, alerts, changes = env
    f = share / "notes.txt"
    for i in range(5):
        f.write_text(f"version {i}")
        guard.handle_ready(str(f))
    assert alerts() == []
    assert [c.kind for c in changes] == ["created"] + ["modified"] * 4


def test_saving_identical_content_is_not_a_change(env):
    guard, share, clock, alerts, changes = env
    f = share / "same.txt"
    f.write_text("same")
    guard.handle_ready(str(f))
    guard.handle_ready(str(f))
    assert len(changes) == 1


def test_change_in_protected_folder_is_alerted(env):
    guard, share, clock, alerts, changes = env
    f = share / "protected" / "contract.txt"
    f.write_text("v1")
    guard.handle_ready(str(f))
    a = alerts()
    assert len(a) == 1 and a[0]["rule"] == "read_only" and a[0]["severity"] == "high"


def test_after_hours_delete_is_alerted(env):
    guard, share, clock, alerts, changes = env
    f = share / "a.txt"
    f.write_text("x")
    guard.handle_ready(str(f))
    clock["now"] = NIGHT
    f.unlink()
    guard.handle_event(FileEvent("deleted", str(f)))
    assert [a["rule"] for a in alerts()] == ["after_hours"]
    assert guard.baseline.get(str(f)) is None


def test_entropy_jump_is_recorded(env):
    guard, share, clock, alerts, changes = env
    f = share / "report.docx"
    f.write_text("normal readable text " * 2000)
    guard.handle_ready(str(f))
    f.write_bytes(os.urandom(50_000))         # "encrypted"
    guard.handle_ready(str(f))
    c = changes[-1]
    assert c.kind == "modified" and c.old_entropy < 5 and c.new_entropy > 7.9


def test_rename_updates_baseline(env):
    guard, share, clock, alerts, changes = env
    f = share / "a.txt"
    f.write_text("x")
    guard.handle_ready(str(f))
    new = share / "a.txt.locked"
    os.rename(f, new)
    guard.handle_event(FileEvent("moved", str(f), str(new)))
    assert guard.baseline.get(str(new)) is not None
    assert guard.baseline.get(str(f)) is None


def test_our_own_quarantine_delete_is_ignored(env):
    guard, share, clock, alerts, changes = env
    f = share / "protected" / "virus.txt"
    guard.self_actions.expect(str(f))
    clock["now"] = NIGHT
    guard.handle_event(FileEvent("deleted", str(f)))
    assert alerts() == [] and changes == []


def test_startup_builds_then_detects_offline_changes(env):
    guard, share, clock, alerts, changes = env
    (share / "a.txt").write_text("a")
    (share / "protected" / "p.txt").write_text("p")
    guard.startup_check([share])            # first run: just record
    assert guard.baseline.count() == 2 and alerts() == []

    # --- service is "off" while these happen ---
    (share / "a.txt").write_text("changed")
    (share / "protected" / "p.txt").unlink()
    (share / "new.txt").write_text("new")

    guard.startup_check([share])
    got = {(a["change"], os.path.basename(a["path"]), a["severity"]) for a in alerts()}
    assert got == {("modified", "a.txt", "low"), ("deleted", "p.txt", "high"),
                   ("created", "new.txt", "low")}


def test_our_own_notice_file_is_recorded_but_not_judged(env):
    guard, share, clock, alerts, changes = env
    notice = share / "protected" / "virus.txt.QUARANTINED.txt"
    guard.self_actions.expect(str(notice))
    notice.write_text("removed")
    guard.handle_ready(str(notice))
    assert alerts() == [] and changes == []
    assert guard.baseline.get(str(notice)) is not None   # so a restart won't flag it


def test_encrypt_then_rename_is_seen_as_rename_plus_content_change(env):
    # Ransomware writes encrypted bytes and renames at once, so the "closed"
    # event for the old name finds nothing. The rename handler must notice.
    guard, share, clock, alerts, changes = env
    f = share / "budget.txt"
    f.write_text("readable numbers and words " * 2000)
    guard.handle_ready(str(f))
    f.write_bytes(os.urandom(50_000))
    locked = share / "budget.txt.locked"
    os.rename(f, locked)
    guard.handle_event(FileEvent("moved", str(f), str(locked)))
    kinds = [c.kind for c in changes]
    assert kinds == ["created", "moved", "modified"]
    assert changes[-1].new_entropy > 7.9 and changes[-1].old_entropy < 5


def test_delete_into_samba_recycle_bin_counts_as_delete(tmp_path):
    from fsguard.baseline import Baseline
    from fsguard.integrity import IntegrityGuard, SelfActions
    from fsguard.log import AlertWriter
    from fsguard.monitor import FileEvent
    from fsguard.policy import Policy
    from fsguard.config import Config

    share = tmp_path / "share"
    (share / "docs").mkdir(parents=True)
    f = share / "docs" / "a.txt"
    f.write_text("hello")
    seen = []
    cfg = Config(watched_folders=[share], work_start=__import__("datetime").time(0, 0),
                 work_end=__import__("datetime").time(23, 59))
    g = IntegrityGuard(Baseline(":memory:"), Policy(cfg), AlertWriter(tmp_path / "a.jsonl"),
                       SelfActions(), on_change=seen.append)
    g.startup_check([share])
    bin_copy = share / ".recycle" / "mallory" / "docs" / "a.txt"
    bin_copy.parent.mkdir(parents=True)
    f.rename(bin_copy)                                   # what vfs_recycle does
    g.handle_event(FileEvent("moved", str(f), str(bin_copy)))
    g.handle_ready(str(bin_copy))                        # the monitor also reports the new name
    assert [(c.kind, c.path) for c in seen] == [("deleted", str(f))]
    assert g.baseline.get(str(bin_copy)) is None and g.baseline.get(str(f)) is None

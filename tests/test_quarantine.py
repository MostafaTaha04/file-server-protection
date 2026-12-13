import os
import stat

import pytest

from fsguard.quarantine import NOTICE_SUFFIX, Quarantine


@pytest.fixture
def q(tmp_path):
    return Quarantine(tmp_path / "quarantine", retry_delay=0.01)


def test_isolate_moves_file_and_leaves_notice(tmp_path, q):
    share = tmp_path / "share"
    share.mkdir()
    bad = share / "invoice.exe"
    bad.write_bytes(b"evil")

    dest = q.isolate(bad, "Eicar-Test-Signature")

    assert not bad.exists()
    assert dest.exists() and dest.name.endswith("_invoice.exe.infected")
    notice = share / ("invoice.exe" + NOTICE_SUFFIX)
    assert "Eicar-Test-Signature" in notice.read_text()


@pytest.mark.skipif(os.name != "posix", reason="Unix permissions")
def test_permissions_are_locked_down(tmp_path, q):
    bad = tmp_path / "bad.txt"
    bad.write_bytes(b"x")
    dest = q.isolate(bad, "Sig")
    assert stat.S_IMODE(os.stat(q.dir).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(dest).st_mode) == 0o600


def test_list_and_release(tmp_path, q):
    bad = tmp_path / "report.pdf"
    bad.write_bytes(b"not really bad")
    q.isolate(bad, "Sig")

    items = q.list()
    assert len(items) == 1 and items[0]["original_path"] == str(bad)

    restored = q.release(items[0]["id"])
    assert restored == bad and bad.read_bytes() == b"not really bad"
    assert q.list() == []
    assert not (tmp_path / ("report.pdf" + NOTICE_SUFFIX)).exists()


def test_retries_when_file_is_locked(tmp_path, q, monkeypatch):
    bad = tmp_path / "locked.txt"
    bad.write_bytes(b"x")
    import fsguard.quarantine as mod
    real_move = mod.shutil.move
    calls = {"n": 0}

    def flaky_move(src, dst):
        calls["n"] += 1
        if calls["n"] < 3:
            raise PermissionError("file is in use")
        return real_move(src, dst)

    monkeypatch.setattr(mod.shutil, "move", flaky_move)
    assert q.isolate(bad, "Sig") is not None
    assert calls["n"] == 3


def test_gives_up_after_max_retries(tmp_path, q, monkeypatch):
    bad = tmp_path / "locked.txt"
    bad.write_bytes(b"x")
    import fsguard.quarantine as mod

    def always_locked(src, dst):
        raise PermissionError("file is in use")

    monkeypatch.setattr(mod.shutil, "move", always_locked)
    assert q.isolate(bad, "Sig") is None
    assert bad.exists()

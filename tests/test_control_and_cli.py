import json

import pytest

from fsguard import control
from fsguard.__main__ import main
from fsguard.quarantine import Quarantine


def test_control_socket_round_trip(tmp_path):
    sock = tmp_path / "s.sock"
    srv = control.ControlServer(sock, {"add": lambda a, b: a + b,
                                       "boom": lambda: 1 / 0})
    srv.start()
    try:
        assert control.call(sock, "add", a=2, b=3) == 5
        with pytest.raises(RuntimeError, match="division"):
            control.call(sock, "boom")
        with pytest.raises(RuntimeError, match="unknown command"):
            control.call(sock, "nope")
    finally:
        srv.stop()


def test_call_when_service_is_not_running(tmp_path):
    with pytest.raises(ConnectionError, match="not running"):
        control.call(tmp_path / "missing.sock", "status")


@pytest.fixture
def cfg_file(tmp_path):
    p = tmp_path / "c.json"
    p.write_text(json.dumps({"watched_folders": [str(tmp_path / "share")],
                             "alerts_file": str(tmp_path / "alerts.jsonl")}))
    return p


def test_cli_add_and_list(tmp_path, cfg_file, capsys):
    new = tmp_path / "finance"
    new.mkdir()
    assert main(["--config", str(cfg_file), "add", str(new), "--read-only"]) == 0
    raw = json.loads(cfg_file.read_text())
    assert str(new.resolve()) in raw["read_only_folders"]
    main(["--config", str(cfg_file), "list"])
    assert "finance" in capsys.readouterr().out


def test_cli_alerts_filter(tmp_path, cfg_file, capsys):
    (tmp_path / "alerts.jsonl").write_text("\n".join(json.dumps(a) for a in [
        {"time": "t1", "kind": "malware", "severity": "high", "message": "EICAR", "path": "/s/a"},
        {"time": "t2", "kind": "ransomware", "severity": "critical", "message": "attack",
         "user": "mallory", "ip": "10.0.0.9"},
    ]) + "\n")
    main(["--config", str(cfg_file), "alerts", "--kind", "ransomware"])
    out = capsys.readouterr().out
    assert "attack" in out and "mallory@10.0.0.9" in out and "EICAR" not in out


def test_cli_status_without_service(cfg_file, capsys):
    assert main(["--config", str(cfg_file), "status"]) == 1
    assert "not running" in capsys.readouterr().err


def test_release_puts_hash_on_allowlist(tmp_path):
    q = Quarantine(tmp_path / "q")
    f = tmp_path / "report.pdf"
    f.write_bytes(b"false positive")
    q.isolate(f, "Some.Signature")
    item = q.list()[0]["id"]
    q.release(item)
    assert len(q.allowlist()) == 1
    with pytest.raises(ValueError):
        q.release("../../etc/passwd")


def test_recover_from_recycle_bin(tmp_path):
    from fsguard.recycle import recover
    share = tmp_path / "share"
    b = share / ".recycle" / "mallory" / "docs"
    b.mkdir(parents=True)
    (b / "a.txt").write_text("a")
    (b / "b.txt").write_text("b")
    (share / "docs").mkdir()
    (share / "docs" / "b.txt").write_text("new b")          # place taken again: keep the new one
    out = recover([share], "mallory")
    assert out["restored"] == 1 and (share / "docs" / "a.txt").read_text() == "a"
    assert (share / "docs" / "b.txt").read_text() == "new b" and len(out["skipped"]) == 1
    with pytest.raises(ValueError):
        recover([share], "../etc")

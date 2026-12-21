import json
import subprocess

from fsguard.log import AlertWriter
from fsguard.responder import SambaResponder, parse_sessions

# Trimmed real output of `smbstatus --json` (Samba 4.19) with two users connected
SMBSTATUS = json.dumps({"sessions": {
    "1": {"server_id": {"pid": "518"}, "username": "alice", "remote_machine": "10.0.0.5",
          "hostname": "ipv4:10.0.0.5:59634"},
    "2": {"server_id": {"pid": "516"}, "username": "mallory", "remote_machine": "10.0.0.9",
          "hostname": "ipv4:10.0.0.9:59620"},
    "3": {"server_id": {"pid": "530"}, "username": "mallory", "remote_machine": "10.0.0.9",
          "hostname": "ipv4:10.0.0.9:59700"},
}})


class FakeRun:
    """Pretends to be subprocess.run and records the commands."""
    def __init__(self, fail=()):
        self.calls, self.fail = [], set(fail)

    def __call__(self, cmd, **kw):
        cmd = [c for c in cmd if c not in ("sudo", "-n")]
        self.calls.append(cmd)
        out = SMBSTATUS if cmd[0] == "smbstatus" else ""
        return subprocess.CompletedProcess(cmd, 1 if cmd[0] in self.fail else 0, out, "")


def make(tmp_path, **kw):
    run = FakeRun(**{k: v for k, v in kw.items() if k == "fail"})
    r = SambaResponder(AlertWriter(tmp_path / "alerts.jsonl"), tmp_path / "incidents",
                       run=run, **{k: v for k, v in kw.items() if k != "fail"})
    return r, run


def test_parse_sessions():
    s = parse_sessions(SMBSTATUS)
    assert {(x.pid, x.user, x.ip) for x in s} == {
        (518, "alice", "10.0.0.5"), (516, "mallory", "10.0.0.9"), (530, "mallory", "10.0.0.9")}


def test_ipv6_hostname():
    data = json.dumps({"sessions": {"1": {"server_id": {"pid": "7"}, "username": "u",
                                          "hostname": "ipv6:[fe80::1]:445"}}})
    assert parse_sessions(data)[0].ip == "fe80::1"


def test_disables_account_first_then_ends_only_the_attackers_sessions(tmp_path):
    r, run = make(tmp_path)
    report = r.respond("mallory", "10.0.0.9", 100, {"signals": {"canary file touched": 1}})
    assert run.calls[0] == ["smbpasswd", "-d", "mallory"]            # FIRST: no reconnect
    killed = [c[1] for c in run.calls if c[0] == "smbcontrol"]
    assert sorted(killed) == ["516", "530"]                           # alice (518) untouched
    assert all(a["ok"] for a in report["actions"])
    assert "mallory" in r.disabled_users


def test_incident_report_is_written(tmp_path):
    r, _ = make(tmp_path)
    r.respond("mallory", "10.0.0.9", 104, {"files_affected": 5})
    files = list((tmp_path / "incidents").glob("incident-*-mallory.json"))
    rep = json.loads(files[0].read_text())
    assert rep["score"] == 104 and rep["detection"]["files_affected"] == 5
    assert rep["response_ms"] >= 0 and rep["how_to_undo"].endswith("enable-user mallory")
    alert = json.loads((tmp_path / "alerts.jsonl").read_text().splitlines()[-1])
    assert alert["kind"] == "response" and alert["ok"] is True


def test_unknown_user_falls_back_to_ip(tmp_path):
    r, run = make(tmp_path)
    r.respond(None, "10.0.0.5", 100)
    assert not any(c[0] == "smbpasswd" for c in run.calls)
    assert [c[1] for c in run.calls if c[0] == "smbcontrol"] == ["518"]


def test_protected_user_is_never_disabled(tmp_path):
    r, run = make(tmp_path)
    r.respond("root", "10.0.0.1", 100)
    assert not any(c[0] == "smbpasswd" for c in run.calls)


def test_alert_only_mode_does_nothing(tmp_path):
    r, run = make(tmp_path, enabled=False)
    r.respond("mallory", "10.0.0.9", 100)
    assert run.calls == []


def test_failure_is_reported_not_hidden(tmp_path):
    r, _ = make(tmp_path, fail={"smbpasswd"})
    report = r.respond("mallory", "10.0.0.9", 100)
    assert report["actions"][0]["ok"] is False
    assert "mallory" not in r.disabled_users

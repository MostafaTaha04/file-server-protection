"""Tests for the Samba audit log reader. The sample lines were captured from a
real Samba 4.19 server with:  full_audit:prefix = %U|%I|%m"""

import threading
import time

from fsguard.samba_audit import Attribution, AuditTailer, parse_line

HDR = "2026-12-20T15:22:00.852663+00:00 srv smbd_audit: "


def test_write_open():
    ev = parse_line(HDR + "mallory|192.168.56.20|WIN10|openat|ok|w|/srv/share/a.docx", now=1.0)
    assert (ev.user, ev.ip, ev.machine, ev.op, ev.path) == \
        ("mallory", "192.168.56.20", "WIN10", "write", "/srv/share/a.docx")


def test_read_open_is_ignored():
    assert parse_line(HDR + "alice|10.0.0.5|PC|openat|ok|r|/srv/share/a.docx") is None


def test_pwrite_send():
    assert parse_line(HDR + "alice|10.0.0.5|PC|pwrite_send|ok|/srv/share/a.txt").op == "write"


def test_rename_has_source_and_destination():
    ev = parse_line(HDR + "mallory|10.0.0.9|PC|renameat|ok|/srv/share/a.txt|/srv/share/a.txt.locked")
    assert ev.op == "rename" and ev.path == "/srv/share/a.txt" and ev.dest == "/srv/share/a.txt.locked"


def test_delete():
    assert parse_line(HDR + "bob|10.0.0.7|PC|unlinkat|ok|/srv/share/old.txt").op == "delete"


def test_failed_operations_and_other_lines_are_ignored():
    assert parse_line(HDR + "bob|10.0.0.7|PC|unlinkat|fail (Permission denied)|/srv/share/x") is None
    assert parse_line("2026-12-20 srv sshd[1]: Accepted password for root") is None
    assert parse_line(HDR + "garbage") is None


def test_attribution_finds_who_touched_a_path():
    attr = Attribution()
    attr.add(parse_line(HDR + "mallory|10.0.0.9|PC|renameat|ok|/s/a.txt|/s/a.txt.locked"))
    assert attr.who("/s/a.txt.locked", wait=0).user == "mallory"
    assert attr.who("/s/a.txt", wait=0).ip == "10.0.0.9"
    assert attr.who("/s/other.txt", wait=0) is None


def test_attribution_waits_for_a_late_audit_line():
    attr = Attribution()
    threading.Timer(0.2, lambda: attr.add(
        parse_line(HDR + "alice|10.0.0.5|PC|pwrite_send|ok|/s/late.txt"))).start()
    ev = attr.who("/s/late.txt", wait=2)
    assert ev is not None and ev.user == "alice"


def test_tailer_reads_new_lines_and_survives_log_rotation(tmp_path):
    log_file = tmp_path / "audit.log"
    log_file.write_text(HDR + "old|1.1.1.1|PC|unlinkat|ok|/s/ignored\n")   # history: skipped
    got = []
    t = AuditTailer(str(log_file), got.append, poll=0.01)
    t.start()
    time.sleep(0.2)
    with open(log_file, "a") as f:
        f.write(HDR + "alice|10.0.0.5|PC|unlinkat|ok|/s/one\n")
    time.sleep(0.3)
    # logrotate: the old file is moved away and a new, empty one is created
    log_file.rename(tmp_path / "audit.log.1")
    log_file.write_text(HDR + "bob|10.0.0.7|PC|unlinkat|ok|/s/two\n")
    time.sleep(0.8)
    t.stop()
    assert [e.user for e in got] == ["alice", "bob"]

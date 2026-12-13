import json
import threading

from fsguard.log import AlertWriter


def test_alerts_are_json_lines(tmp_path):
    w = AlertWriter(tmp_path / "alerts.jsonl")
    w.alert("malware", "high", "EICAR found", path="/srv/share/a.txt")
    lines = (tmp_path / "alerts.jsonl").read_text().splitlines()
    rec = json.loads(lines[0])
    assert rec["kind"] == "malware" and rec["path"] == "/srv/share/a.txt"


def test_many_threads_never_corrupt_the_file(tmp_path):
    w = AlertWriter(tmp_path / "alerts.jsonl")
    threads = [threading.Thread(target=lambda: [w.alert("t", "low", "x") for _ in range(50)])
               for _ in range(8)]
    for t in threads: t.start()
    for t in threads: t.join()
    lines = (tmp_path / "alerts.jsonl").read_text().splitlines()
    assert len(lines) == 400
    for line in lines:
        json.loads(line)  # every line must be valid JSON

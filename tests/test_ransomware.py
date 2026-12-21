import json

import pytest

from fsguard.log import AlertWriter
from fsguard.policy import Change
from fsguard.ransomware import RansomwareDetector, plant_canaries


class Clock:
    def __init__(self): self.t = 1000.0
    def __call__(self): return self.t


@pytest.fixture
def det(tmp_path):
    clock = Clock()
    responses = []
    d = RansomwareDetector(AlertWriter(tmp_path / "alerts.jsonl"), window_seconds=10,
                           threshold=100, clock=clock,
                           responder=lambda u, ip, s, details=None: responses.append((u, ip, s)))
    d.test_clock, d.test_responses = clock, responses
    d.alerts_file = tmp_path / "alerts.jsonl"
    return d


def encrypt(det, i, user="mallory", ip="10.0.0.9", rename=True):
    """What ONE file encrypted by ransomware looks like to the detector."""
    p = f"/share/doc_{i}.txt"
    det.on_change(Change("modified", p, user=user, ip=ip, old_entropy=4.4, new_entropy=7.95))
    if rename:
        det.on_change(Change("moved", p, dest=p + ".locked", user=user, ip=ip))


def test_points_for_each_kind_of_change(det):
    pts = lambda ch: sum(p for p, _ in det.points_for(ch))
    assert pts(Change("modified", "/s/a.txt", old_entropy=4.5, new_entropy=4.6)) == 2
    assert pts(Change("modified", "/s/a.txt", old_entropy=4.5, new_entropy=7.9)) == 12
    assert pts(Change("moved", "/s/a.txt", dest="/s/b.txt")) == 2               # plain rename
    assert pts(Change("moved", "/s/a.txt", dest="/s/a.txt.locked")) == 8        # new extension
    assert pts(Change("deleted", "/s/a.txt")) == 2
    assert pts(Change("created", "/s/new.bin", new_entropy=7.99)) == 3
    assert pts(Change("created", "/s/photo.jpg", new_entropy=7.99)) == 0       # jpg is always ~8
    assert pts(Change("created", "/s/notes.txt", new_entropy=4.2)) == 0


def test_ransomware_is_caught_after_a_few_files(det):
    for i in range(20):
        encrypt(det, i)
        if det.test_responses:
            break
    assert det.test_responses == [("mallory", "10.0.0.9", 100)]
    assert i + 1 <= 5                     # 20 points per file -> caught at file 5
    alert = json.loads(det.alerts_file.read_text().splitlines()[0])
    assert alert["kind"] == "ransomware" and alert["severity"] == "critical"


def test_in_place_encryption_without_rename_is_also_caught(det):
    for i in range(20):
        encrypt(det, i, rename=False)
        if det.test_responses:
            break
    assert i + 1 <= 9


def test_normal_office_work_does_not_trigger(det):
    # 30 documents saved and 5 renamed (same extension) by one user in 10 s
    for i in range(30):
        det.on_change(Change("modified", f"/s/r{i}.docx", user="alice", ip="1.1.1.1",
                             old_entropy=7.8, new_entropy=7.9))
    for i in range(5):
        det.on_change(Change("moved", f"/s/r{i}.docx", dest=f"/s/final_{i}.docx", user="alice"))
    assert det.score("alice", "1.1.1.1") < 100 and not det.test_responses


def test_points_expire_after_the_window(det):
    for i in range(4):
        encrypt(det, i)                    # 80 points
    det.test_clock.t += 11                 # 11 seconds later: all expired
    assert det.score("mallory", "10.0.0.9") == 0
    encrypt(det, 99)
    assert not det.test_responses          # 20 < 100


def test_each_client_has_its_own_score(det):
    for i in range(3):
        encrypt(det, i, user="mallory", ip="10.0.0.9")
        encrypt(det, i + 10, user="bob", ip="10.0.0.7")
    assert det.score("mallory", "10.0.0.9") == 60
    assert det.score("bob", "10.0.0.7") == 60
    assert not det.test_responses


def test_alarm_fires_once_not_for_every_following_file(det):
    for i in range(30):
        encrypt(det, i)
    assert len(det.test_responses) == 1


def test_mass_delete_is_detected(det):
    for i in range(60):
        det.on_change(Change("deleted", f"/s/{i}.txt", user="bob", ip="10.0.0.7"))
    assert det.test_responses and det.test_responses[0][0] == "bob"


def test_canary_triggers_immediately(tmp_path, det):
    share = tmp_path / "share"
    (share / "finance").mkdir(parents=True)
    det.canaries = plant_canaries([share])
    assert len(det.canaries) == 4          # 2 in the root + 2 in finance/
    canary = sorted(det.canaries)[0]
    det.on_change(Change("modified", canary, user="mallory", ip="10.0.0.9"))
    assert det.test_responses == [("mallory", "10.0.0.9", 100)]


def test_saving_the_same_file_many_times_is_not_an_attack(tmp_path):
    from fsguard.log import AlertWriter
    from fsguard.policy import Change
    from fsguard.ransomware import RansomwareDetector
    t = [0.0]
    det = RansomwareDetector(AlertWriter(tmp_path / "a.jsonl"), clock=lambda: t[0])
    for i in range(200):                       # autosave: 200 saves in 10 s
        t[0] = i * 0.05
        det.on_change(Change("modified", "/share/alice_notes.txt", user="alice", ip="10.0.0.5",
                             old_entropy=4.0, new_entropy=4.1))
    assert det.score("alice", "10.0.0.5") == 2

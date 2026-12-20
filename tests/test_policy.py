import json
from datetime import datetime

import pytest

from fsguard.config import load_config
from fsguard.policy import Change, Policy


@pytest.fixture
def policy(tmp_path):
    cfg_file = tmp_path / "c.json"
    cfg_file.write_text(json.dumps({
        "watched_folders": [str(tmp_path / "share")],
        "read_only_folders": [str(tmp_path / "share" / "protected")],
        "allowed_users": ["alice", "bob"],
        "working_hours": {"start": "08:00", "end": "18:00"},
    }))
    return Policy(load_config(cfg_file)), tmp_path / "share"


NOON = datetime(2026, 12, 14, 12, 0)
NIGHT = datetime(2026, 12, 14, 3, 0)


def rules(violations):
    return sorted(v.rule for v in violations)


def test_normal_edit_is_allowed(policy):
    p, share = policy
    assert p.check(Change("modified", str(share / "a.docx"), when=NOON, user="alice")) == []


def test_edit_in_read_only_folder(policy):
    p, share = policy
    v = p.check(Change("modified", str(share / "protected" / "salaries.xlsx"), when=NOON))
    assert rules(v) == ["read_only"] and v[0].severity == "high"


def test_moving_a_file_into_read_only_folder(policy):
    p, share = policy
    v = p.check(Change("moved", str(share / "x.txt"), dest=str(share / "protected" / "x.txt"), when=NOON))
    assert rules(v) == ["read_only"]


def test_after_hours(policy):
    p, share = policy
    assert rules(p.check(Change("deleted", str(share / "a.txt"), when=NIGHT))) == ["after_hours"]


def test_unknown_user(policy):
    p, share = policy
    assert rules(p.check(Change("created", str(share / "a.txt"), when=NOON, user="mallory"))) == ["unknown_user"]


def test_unknown_user_is_skipped_when_user_is_not_known_yet(policy):
    p, share = policy
    assert p.check(Change("created", str(share / "a.txt"), when=NOON, user=None)) == []


def test_everything_wrong_at_once(policy):
    p, share = policy
    v = p.check(Change("deleted", str(share / "protected" / "a.txt"), when=NIGHT, user="mallory"))
    assert rules(v) == ["after_hours", "read_only", "unknown_user"]


def test_similar_folder_name_is_not_read_only(policy):
    # "protected_old" starts with "protected" but is a different folder
    p, share = policy
    assert p.check(Change("modified", str(share / "protected_old" / "a.txt"), when=NOON)) == []

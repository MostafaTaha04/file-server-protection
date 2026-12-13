import json
from datetime import time

from pathlib import Path

import pytest

from fsguard.config import ConfigError, load_config


def write(tmp_path, data):
    p = tmp_path / "config.json"
    p.write_text(json.dumps(data))
    return p


def test_minimal_config_uses_defaults(tmp_path):
    cfg = load_config(write(tmp_path, {"watched_folders": ["/srv/share"]}))
    assert cfg.watched_folders == [Path("/srv/share")]
    assert cfg.scan_workers == 4
    assert cfg.clamd_port == 3310


def test_working_hours(tmp_path):
    cfg = load_config(write(tmp_path, {
        "watched_folders": ["/srv/share"],
        "working_hours": {"start": "09:00", "end": "17:00"},
    }))
    assert cfg.is_working_hours(time(12, 0))
    assert not cfg.is_working_hours(time(3, 0))


def test_missing_watched_folders_is_an_error(tmp_path):
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, {}))


def test_bad_time_is_an_error(tmp_path):
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, {"watched_folders": ["/x"], "working_hours": {"start": "nine"}}))


def test_missing_file_is_an_error(tmp_path):
    with pytest.raises(ConfigError):
        load_config(tmp_path / "nope.json")

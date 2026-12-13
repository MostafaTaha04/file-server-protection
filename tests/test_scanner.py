import pytest

from fsguard.eicar import eicar_bytes
from fsguard.scanner import ClamdClient
from tests.fake_clamd import FakeClamd


@pytest.fixture
def clamd():
    server = FakeClamd(max_stream=1024 * 1024)
    yield server
    server.close()


def test_ping(clamd):
    assert ClamdClient(port=clamd.port).ping()


def test_ping_when_clamd_is_down():
    assert not ClamdClient(port=1, timeout=1).ping()


def test_clean_file(tmp_path, clamd):
    f = tmp_path / "ok.txt"
    f.write_text("hello")
    r = ClamdClient(port=clamd.port).scan_file(str(f))
    assert r.status == "clean" and not r.infected


def test_eicar_is_infected(tmp_path, clamd):
    f = tmp_path / "eicar.txt"
    f.write_bytes(eicar_bytes())
    r = ClamdClient(port=clamd.port).scan_file(str(f))
    assert r.infected and r.signature == "Eicar-Test-Signature"


def test_eicar_hidden_after_64kb_chunk_boundary(tmp_path, clamd):
    # The virus starts in the 2nd chunk: proves we send ALL chunks.
    f = tmp_path / "big.bin"
    f.write_bytes(b"A" * (64 * 1024 + 10) + eicar_bytes())
    assert ClamdClient(port=clamd.port).scan_file(str(f)).infected


def test_too_big_file_is_an_error_not_clean(tmp_path, clamd):
    f = tmp_path / "huge.bin"
    f.write_bytes(b"A" * (2 * 1024 * 1024))
    r = ClamdClient(port=clamd.port).scan_file(str(f))
    assert r.status == "error" and "size limit" in r.detail


def test_clamd_down_is_an_error(tmp_path):
    f = tmp_path / "x.txt"
    f.write_text("x")
    assert ClamdClient(port=1, timeout=1).scan_file(str(f)).status == "error"


def test_parse_replies():
    p = ClamdClient._parse
    assert p("stream: OK").status == "clean"
    assert p("stream: Win.Test.EICAR_HDB-1 FOUND").signature == "Win.Test.EICAR_HDB-1"
    assert p("").status == "error"

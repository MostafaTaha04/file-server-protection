import os

from fsguard.entropy import file_entropy, shannon_entropy


def test_empty_and_constant_data_have_zero_entropy():
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(b"A" * 1000) == 0.0


def test_two_equal_symbols_is_one_bit():
    assert shannon_entropy(b"AB" * 500) == 1.0


def test_all_256_byte_values_equally_is_eight_bits():
    assert shannon_entropy(bytes(range(256)) * 10) == 8.0


def test_text_is_low_and_random_is_high(tmp_path):
    text = tmp_path / "doc.txt"
    text.write_text("The quick brown fox jumps over the lazy dog. " * 500)
    rnd = tmp_path / "enc.bin"
    rnd.write_bytes(os.urandom(100_000))   # looks like encrypted data
    assert file_entropy(str(text)) < 5.0
    assert file_entropy(str(rnd)) > 7.9


def test_only_first_64kb_is_read(tmp_path):
    f = tmp_path / "mixed.bin"
    f.write_bytes(b"A" * 64 * 1024 + os.urandom(1_000_000))
    assert file_entropy(str(f)) == 0.0

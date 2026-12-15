import json

import pytest

from smp import timing


def test_naive_modexp_matches_pow():
    for base, exponent, modulus in [(2, 10, 1000), (7, 0, 13), (123456789, 65537, 2**127 - 1), (5, 2**200 + 3, 2**255 - 19)]:
        assert timing.naive_modexp(base, exponent, modulus) == pow(base, exponent, modulus)


def test_exponent_with_weight():
    for ones in (1, 5, 64):
        value = timing.exponent_with_weight(64, ones)
        assert value.bit_length() == 64
        assert bin(value).count("1") == ones
    with pytest.raises(ValueError):
        timing.exponent_with_weight(8, 9)


def test_naive_equal():
    assert timing.naive_equal(b"abc", b"abc")
    assert not timing.naive_equal(b"abc", b"abd")
    assert not timing.naive_equal(b"abc", b"ab")


def test_lesson_shows_the_side_channels():
    result = timing.run_lesson(bits=256, samples=5, repeats=2, compare_bytes=4096)
    assert result["parameters"]["bits"] == 256
    assert result["modexp_naive"]["ratio"] > 1.2
    assert result["compare_naive"]["ratio"] > 5
    assert 0.2 < result["compare_constant_time"]["ratio"] < 5
    assert len(timing.summary_lines(result)) == 5


def test_main_writes_json(tmp_path, capsys):
    out = tmp_path / "timing.json"
    assert timing.main(["--bits", "128", "--samples", "3", "--out", str(out)]) == 0
    assert json.loads(out.read_text())["parameters"]["bits"] == 128
    assert "[timing]" in capsys.readouterr().out

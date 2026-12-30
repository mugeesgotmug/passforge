import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from passforge import WORDS, analyse, generate_passphrase, generate_password


def test_common_password_is_very_weak():
    r = analyse("password")
    assert r.score == 0
    assert any("common password" in f for f in r.findings)


def test_decorated_common_password_still_caught():
    r = analyse("P@ssw0rd123!")
    assert r.score <= 1
    assert any("common password" in f for f in r.findings)


def test_keyboard_walk_flagged():
    r = analyse("qwertyuiop99")
    assert any("keyboard walk" in f for f in r.findings)


def test_year_flagged():
    r = analyse("Jaipur@2024xyz")
    assert any("year" in f for f in r.findings)


def test_sequence_flagged():
    r = analyse("abcd1234EFGH")
    assert any("sequence" in f for f in r.findings)


def test_generated_password_is_strong():
    for _ in range(20):
        r = analyse(generate_password(20))
        assert r.score >= 3, r


def test_generated_password_length_and_classes():
    pw = generate_password(24)
    assert len(pw) == 24
    assert any(c.islower() for c in pw)
    assert any(c.isupper() for c in pw)
    assert any(c.isdigit() for c in pw)


def test_passphrase_words_come_from_list():
    phrase = generate_passphrase(5)
    parts = phrase.split("-")
    assert len(parts) == 5
    assert all(p in WORDS for p in parts)


def test_long_passphrase_scores_well():
    r = analyse("correct-horse-battery-staple-river")
    assert r.score >= 2


def test_empty_password():
    r = analyse("")
    assert r.score == 0

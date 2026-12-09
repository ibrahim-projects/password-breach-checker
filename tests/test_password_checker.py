import hashlib
from unittest.mock import patch

import password_checker as pc


def test_common_password_is_very_weak():
    report = pc.analyze_strength("password123")
    assert report.score == 0
    assert any("common" in issue for issue in report.issues)


def test_leetspeak_common_password_detected():
    report = pc.analyze_strength("P@ssw0rd")
    assert report.score <= 1


def test_long_random_password_is_strong():
    report = pc.analyze_strength("t7#Qv!9zLm$2Rk@8wXe")
    assert report.score >= 3
    assert set(report.char_classes) == {"lowercase", "uppercase", "digits", "symbols"}


def test_sequences_and_keyboard_walks_flagged():
    assert pc._has_sequence("xx1234yy")
    assert pc._has_keyboard_walk("myqwertypass")
    assert not pc._has_sequence("a1b9c3")


class _FakeResponse:
    def __init__(self, text):
        self.text = text

    def raise_for_status(self):
        pass


def test_breach_check_only_sends_hash_prefix():
    pw = "hunter2"
    sha1 = hashlib.sha1(pw.encode()).hexdigest().upper()
    body = f"0000000000000000000000000000000000A:0\n{sha1[5:]}:42\n"
    with patch.object(pc.requests, "get", return_value=_FakeResponse(body)) as fake_get:
        result = pc.check_breach(pw)
    called_url = fake_get.call_args[0][0]
    assert called_url.endswith("/" + sha1[:5])
    assert pw not in called_url and sha1 not in called_url
    assert result.breached and result.count == 42


def test_breach_check_ignores_padding_and_misses():
    with patch.object(pc.requests, "get", return_value=_FakeResponse("ABCDEF:0\n")):
        result = pc.check_breach("a-very-unusual-passphrase-xyz")
    assert result.checked and not result.breached

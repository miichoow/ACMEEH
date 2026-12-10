"""Bounded-time profile patterns (BUG-008)."""

from __future__ import annotations

import time

import pytest

from acmeeh.core import safe_regex
from acmeeh.services.csr_validator import _check_cn_constraints, _check_san_constraints


class TestSafeRegex:
    def test_fullmatch(self):
        assert safe_regex.fullmatch(r"[a-z]+\.example\.com", "www.example.com") is True
        assert safe_regex.fullmatch(r"[a-z]+\.example\.com", "www.example.org") is False
        # fullmatch semantics, not search
        assert safe_regex.fullmatch(r"example", "an example") is False

    def test_catastrophic_pattern_times_out_quickly(self):
        start = time.monotonic()
        with pytest.raises(safe_regex.PatternTimeoutError):
            safe_regex.fullmatch(r"(a|aa)+$", "a" * 60 + "!")
        assert time.monotonic() - start < 2

    def test_invalid_pattern(self):
        with pytest.raises(safe_regex.error):
            safe_regex.fullmatch("(", "x")

    def test_validate_accepts_ordinary_patterns(self):
        for pattern in (
            r"[a-z0-9.-]+\.example\.com",
            r".*",
            r"CN=[^,]+",
            r"(www|api)\.example\.com",
        ):
            safe_regex.validate_pattern(pattern)

    @pytest.mark.parametrize("pattern", [r"(a|aa)+$", r"^(a|a)+$", r"^(a|aa)*$"])
    def test_validate_rejects_catastrophic_patterns(self, pattern):
        with pytest.raises(safe_regex.PatternTimeoutError):
            safe_regex.validate_pattern(pattern)

    def test_validate_rejects_invalid_patterns(self):
        with pytest.raises(safe_regex.error):
            safe_regex.validate_pattern("[unclosed")


class TestProfileChecksAreBounded:
    @staticmethod
    def _run(check, *args):
        violations: list[str] = []
        start = time.monotonic()
        check(*args, violations)
        return violations, time.monotonic() - start

    def test_hostile_common_name_does_not_hang(self):
        violations, elapsed = self._run(
            _check_cn_constraints, {"common_name_regex": r"(a|aa)+$"}, ["a" * 31 + "!"]
        )
        assert elapsed < 2
        assert violations
        assert "timed out" in violations[0]

    def test_hostile_san_does_not_hang(self):
        from unittest.mock import MagicMock

        violations, elapsed = self._run(
            _check_san_constraints,
            {"san_regex": r"(a|aa)+$"},
            MagicMock(),
            [("DNS_NAME", "a" * 40 + "!")],
        )
        assert elapsed < 2
        assert any("timed out" in v for v in violations)

    def test_overlong_values_are_rejected_before_matching(self):
        violations, _ = self._run(_check_cn_constraints, {"common_name_regex": r".*"}, ["a" * 65])
        assert violations and "longer than" in violations[0]

    def test_normal_match_and_mismatch(self):
        ok, _ = self._run(_check_cn_constraints, {"common_name_regex": r"[a-z.]+"}, ["a.test"])
        assert ok == []
        bad, _ = self._run(_check_cn_constraints, {"common_name_regex": r"[a-z.]+"}, ["A.TEST"])
        assert "does not match required pattern" in bad[0]

    def test_invalid_stored_pattern_is_a_violation_not_a_crash(self):
        violations, _ = self._run(_check_cn_constraints, {"common_name_regex": "("}, ["a.test"])
        assert "invalid" in violations[0]

    def test_subject_regex_is_bounded_too(self):
        from unittest.mock import MagicMock

        csr = MagicMock()
        csr.subject.rfc4514_string.return_value = "a" * 40 + "!"
        violations, elapsed = self._run(
            _check_san_constraints, {"subject_regex": r"(a|aa)+$"}, csr, []
        )
        assert elapsed < 2
        assert any("timed out" in v for v in violations)

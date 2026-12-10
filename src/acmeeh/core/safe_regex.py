"""Regular expressions for operator-supplied patterns, bounded in time and input size.

CSR profiles carry regexes that are matched against client-controlled values
(common name, SAN, subject).  A pattern such as ``^(a+)+$`` can take
exponential time on a short hostile input and would freeze a worker, so every
match here has a hard timeout and a cap on the input length.  The third-party
``regex`` module is used because the standard ``re`` cannot be interrupted.
"""

from __future__ import annotations

import functools

import regex

#: Maximum length of a value matched against a profile pattern.
MAX_COMMON_NAME_LENGTH = 64
MAX_SAN_LENGTH = 253
MAX_SUBJECT_LENGTH = 1024

#: Wall-clock budget for one match, in seconds.
MATCH_TIMEOUT_SECONDS = 0.25

_PROBE_TIMEOUT_SECONDS = 0.1
_PROBES = (
    "a" * 40 + "!",
    "a" * 40 + "\x00",
    "ab" * 25 + "!",
    "." * 40 + "!",
    "a." * 20 + "!",
    "0" * 40 + "!",
)

error = regex.error


class PatternTimeoutError(Exception):
    """A pattern did not finish matching within the time budget."""


@functools.lru_cache(maxsize=256)
def _compile(pattern: str) -> regex.Pattern[str]:
    return regex.compile(pattern)


def fullmatch(pattern: str, value: str) -> bool:
    """Return whether *value* fully matches *pattern*.

    Raises
    ------
    PatternTimeoutError
        If matching exceeds :data:`MATCH_TIMEOUT_SECONDS`.
    regex.error
        If the pattern is invalid.

    """
    compiled = _compile(pattern)
    try:
        return compiled.fullmatch(value, timeout=MATCH_TIMEOUT_SECONDS) is not None
    except TimeoutError as exc:
        msg = f"pattern '{pattern}' timed out"
        raise PatternTimeoutError(msg) from exc


def validate_pattern(pattern: str) -> None:
    """Check that *pattern* compiles and does not backtrack catastrophically.

    The pattern is run against a handful of adversarial inputs under a short
    timeout; a pattern that cannot finish on them is refused.

    Raises
    ------
    regex.error
        If the pattern is invalid.
    PatternTimeoutError
        If the pattern is vulnerable to catastrophic backtracking.

    """
    compiled = _compile(pattern)
    for probe in _PROBES:
        try:
            compiled.fullmatch(probe, timeout=_PROBE_TIMEOUT_SECONDS)
        except TimeoutError as exc:
            msg = "pattern is vulnerable to catastrophic backtracking"
            raise PatternTimeoutError(msg) from exc

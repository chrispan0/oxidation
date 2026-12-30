#!/usr/bin/env python3
"""Printk-tolerant serial marker matching for the Pure proof harnesses.

Kernel printk records share the serial console with PID 1 (default
entries boot loglevel=5, the rescue entry loglevel=7, and
direct-kernel proofs pass their own levels) and can land in the
middle of a userspace marker
line, splitting it across the record:
  OXIDATION_PURE_FAIL_CLO[   42.123456] oxidation-guard drop: ...
  SED ...; network services withheld
(2026-12-25 alpha boot proof: the no-seed leg failed only this
string match while the guest behaved fail-closed.) Marker matching
therefore also runs on a normalized copy of the transcript with
complete timestamped printk records removed, which rejoins a split
marker. Only whole kernel records are stripped; every other byte
must still match exactly, so a marker split by userspace output, or
absent, still does not match. An incomplete record (no newline yet)
is left in place; polling callers match again once it completes.

Used for positive waits/assertions and for negative serial checks
alike: a forbidden string split by printk is still detected, so
negatives get stricter, never weaker. Not for AVC inventory (AVCs
are printk records; normalizing would delete the evidence) and not
for SSH/HTTP/file channels, where printk cannot interleave.
"""
import re

_PRINTK_RECORD = re.compile(rb"(?:<\d+>)?\[\s*\d+\.\d+\][^\r\n]*(?:\r\n|\n)")


def _as_bytes(value):
    if isinstance(value, str):
        return value.encode()
    return bytes(value)


def normalize_serial(transcript):
    """Transcript bytes with complete kernel printk records removed."""
    return _PRINTK_RECORD.sub(b"", _as_bytes(transcript))


def marker_seen(transcript, marker):
    """True if marker occurs raw, or rejoined after printk removal.

    Transcript and marker may each be str or bytes/bytearray.
    """
    raw = _as_bytes(transcript)
    needle = _as_bytes(marker)
    return needle in raw or needle in normalize_serial(raw)


def marker_count(transcript, marker):
    """Occurrences raw or printk-rejoined, whichever counts more.

    The max keeps a marker that legitimately sits inside a printk
    record counted, while a split marker counts once rejoined.
    """
    raw = _as_bytes(transcript)
    needle = _as_bytes(marker)
    return max(raw.count(needle), normalize_serial(raw).count(needle))


def serial_search(pattern, transcript):
    """re.search(pattern, ...) on normalized serial text, then raw.

    For patterns spanning a possible printk split (e.g. a host-key
    fingerprint: on raw text a non-space run would swallow the "[" of the
    splitting record and truncate the capture). Normalized first
    rejoins the split; the raw fallback still finds a pattern that
    only occurs inside a printk record itself.
    """
    raw = _as_bytes(transcript).decode(errors="replace")
    match = re.search(
        pattern, normalize_serial(raw).decode(errors="replace"))
    if match is not None:
        return match
    return re.search(pattern, raw)

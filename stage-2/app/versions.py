"""Ecosystem version grammars, total ordering, and equivalence for Exposure Stage 2."""
from __future__ import annotations

import functools
import json
import re
from typing import Any

ECOSYSTEMS: tuple[str, ...] = ("plain", "wren", "heron", "crane")
ECOSYSTEM_SET: frozenset[str] = frozenset(ECOSYSTEMS)
MAX_VERSION_LEN = 64

_NUM = r"(?:0|[1-9][0-9]{0,8})"
_NUM_FULL_RE = re.compile(_NUM)
_DIGITS_ONLY_RE = re.compile(r"[0-9]+")

_PLAIN_RE = re.compile(rf"({_NUM})\.({_NUM})\.({_NUM})")
_WREN_RE = re.compile(
    rf"({_NUM})\.({_NUM})\.({_NUM})"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
)
_HERON_RE = re.compile(
    rf"(?:({_NUM})!)?({_NUM}(?:\.{_NUM}){{0,4}})(?:(a|b|rc)({_NUM})|\.(post|dev)({_NUM}))?"
)
_CRANE_RE = re.compile(rf"(?:({_NUM}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_TEN_DIGITS_RE = re.compile(r"[0-9]{10}")
_CRANE_RUN_RE = re.compile(r"([^0-9]*)([0-9]*)")

_HERON_SUFFIX_RANK: dict[str | None, int] = {
    "dev": 0,
    "a": 1,
    "b": 2,
    "rc": 3,
    None: 4,
    "post": 5,
}

# Spec Stage 2 (crane): '~' < end-of-run < letters ('A'..'Z' < 'a'..'z') < '.' < '+'
_CRANE_CHAR_WEIGHT: dict[str, int] = {"~": -1, ".": 300, "+": 301}
_CRANE_END = ((0,), 0)

VersionKey = tuple[Any, ...]


def _parse_plain(text: str) -> VersionKey:
    match = _PLAIN_RE.fullmatch(text)
    if not match:
        raise ValueError(f"invalid plain version: {text!r}")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def _parse_wren(text: str) -> VersionKey:
    match = _WREN_RE.fullmatch(text)
    if not match:
        raise ValueError(f"invalid wren version: {text!r}")
    core = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    prerelease = match.group(4)
    if prerelease is None:
        return (core, 1, ())
    ids: list[tuple[int, int | str]] = []
    for ident in prerelease.split("."):
        if _DIGITS_ONLY_RE.fullmatch(ident):
            if not _NUM_FULL_RE.fullmatch(ident):
                raise ValueError(f"invalid numeric wren prerelease identifier: {text!r}")
            # Spec Stage 2 (wren): numeric identifier is NEWER than alphanumeric identifier.
            ids.append((1, int(ident)))
        else:
            ids.append((0, ident))
    return (core, 0, tuple(ids))


def _parse_heron(text: str) -> VersionKey:
    match = _HERON_RE.fullmatch(text)
    if not match:
        raise ValueError(f"invalid heron version: {text!r}")
    epoch_str, release_str, pre_kind, pre_num, other_kind, other_num = match.groups()
    parts = [int(p) for p in release_str.split(".")]
    while len(parts) < 5:
        parts.append(0)
    if pre_kind is not None:
        kind, num = pre_kind, int(pre_num)
    elif other_kind is not None:
        kind, num = other_kind, int(other_num)
    else:
        kind, num = None, 0
    return (int(epoch_str) if epoch_str is not None else 0, tuple(parts), _HERON_SUFFIX_RANK[kind], num)


def _crane_part(text: str) -> tuple[tuple[tuple[int, ...], int], ...]:
    runs: list[tuple[tuple[int, ...], int]] = []
    for non_digits, digits in _CRANE_RUN_RE.findall(text):
        if not non_digits and not digits:
            continue
        nd_weights = tuple(_CRANE_CHAR_WEIGHT.get(ch, ord(ch)) for ch in non_digits) + (0,)
        d_val = int(digits) if digits else 0
        runs.append((nd_weights, d_val))
    runs.append(_CRANE_END)
    return tuple(runs)


def _parse_crane(text: str) -> VersionKey:
    match = _CRANE_RE.fullmatch(text)
    if not match:
        raise ValueError(f"invalid crane version: {text!r}")
    if _TEN_DIGITS_RE.search(text):
        raise ValueError(f"digit run exceeds 9 digits in crane version: {text!r}")
    epoch_str, upstream, revision = match.groups()
    epoch = int(epoch_str) if epoch_str is not None else 0
    return (epoch, _crane_part(upstream), _crane_part(revision if revision is not None else "0"))


_PARSERS = {
    "plain": _parse_plain,
    "wren": _parse_wren,
    "heron": _parse_heron,
    "crane": _parse_crane,
}


@functools.lru_cache(maxsize=65536)
def parse_version(ecosystem: str, text: str) -> VersionKey:
    """Validate and parse a version string in `ecosystem` into a totally-ordered comparable key.

    Two versions in the same ecosystem are equivalent iff their returned keys compare equal.
    Raises ValueError on unknown ecosystem, non-ASCII text, length > 64, or grammar violation.
    """
    parser = _PARSERS.get(ecosystem)
    if parser is None:
        raise ValueError(f"unknown ecosystem: {ecosystem!r}")
    if type(text) is not str or len(text) == 0 or len(text) > MAX_VERSION_LEN or not text.isascii():
        raise ValueError(f"invalid {ecosystem} version: {text!r}")
    return parser(text)


def canonical_version_key(ecosystem: str, text: str) -> str:
    """Deterministic injective string representation of a parsed version key for SQLite."""
    return json.dumps(parse_version(ecosystem, text), separators=(",", ":"), ensure_ascii=True)

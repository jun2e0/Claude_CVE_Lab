"""Collision-proof names for per-round scratch artifacts.

Both collaborators date-stamp their round files, and both run rounds on the same days, so
`scripts/_slugs_20260804.txt` is a filename two people write independently.  On 2026-08-04 exactly
that happened: an auto-sync commit replaced this machine's slug list with the other researcher's
targets, and a measurement run then used the wrong 20 plugins and reported 1 candidate instead of
30.  Nothing errored.  That is the whole danger - a name collision here does not fail, it quietly
answers a different question.

CLAUDE.md already warned about `_bulklog_<date>_<time>.txt` for the same reason; the lesson is that
a date is not a unique key for a round.  The seed is: it is chosen per round and it is exactly what
makes the round reproducible.

    scripts/_slugs_20260804_s731018.txt      <- unambiguous, and self-documenting
    scripts/_slugs_20260804.txt              <- two researchers, one file

`write_round_file` additionally refuses to clobber an existing file whose contents differ, so even a
seed collision surfaces as an error instead of as silently different data.
"""
from __future__ import annotations

import datetime as _dt
from pathlib import Path

from . import config


class RoundFileCollision(RuntimeError):
    """A round artifact of this name exists with different contents."""


def round_name(kind: str, seed: int | str | None = None, when: _dt.date | None = None,
               ext: str = "txt") -> str:
    """`_<kind>_<YYYYMMDD>[_s<seed>].<ext>` - the seed is what disambiguates collaborators."""
    day = (when or _dt.date.today()).strftime("%Y%m%d")
    tail = f"_s{seed}" if seed is not None else ""
    return f"_{kind}_{day}{tail}.{ext}"


def round_path(kind: str, seed: int | str | None = None, when: _dt.date | None = None,
               ext: str = "txt") -> Path:
    return Path(config.WORKSPACE) / "scripts" / round_name(kind, seed, when, ext)


def write_round_file(kind: str, text: str, seed: int | str | None = None,
                     when: _dt.date | None = None, ext: str = "txt",
                     force: bool = False) -> Path:
    """Write a round artifact, refusing to overwrite different content.

    Re-writing identical content is fine (a re-run of the same round), so the check compares
    contents rather than mere existence.
    """
    p = round_path(kind, seed, when, ext)
    if p.exists() and not force:
        old = p.read_text(encoding="utf-8", errors="replace")
        if old != text:
            raise RoundFileCollision(
                f"{p.name} already exists with different contents "
                f"({len(old.split())} vs {len(text.split())} whitespace-separated items). "
                f"That usually means a collaborator's round used the same name - pass a --seed so "
                f"the name carries it, or use force=True if you really mean to replace it."
            )
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p

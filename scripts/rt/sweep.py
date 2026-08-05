"""engine 8 — entry-point sweep, as a pipeline stage.

`scripts/guard_sweep.py` owns the logic (regexes, transitive guard resolution, the sensitive-object
criterion). This module is the thin adapter that lets `rt/pipeline.py` call it without depending on
the caller's sys.path: guard_sweep lives at scripts/ level, rt/ is a package inside it, and the
entry-point scripts are what normally put scripts/ on the path.

Kept deliberately thin. The sweep decides VENUE (whether a BAC finding clears Patchstack's
sensitive-object bar), so there must be exactly one implementation of it - the same reason
rt/sensitive.py exists.
"""
from __future__ import annotations

import sys
from pathlib import Path

from . import config

_SCRIPTS = str(config.WORKSPACE / "scripts")


def _impl():
    if _SCRIPTS not in sys.path:
        sys.path.insert(0, _SCRIPTS)
    import guard_sweep  # noqa: PLC0415
    return guard_sweep


def sweep_tree(root: Path, guards=(), depth: int = 3, unauth_only: bool = False,
               sensitive: bool = True) -> dict:
    """Run the entry-point sweep over one plugin and return it as data.

    See guard_sweep.sweep_tree for the returned shape.
    """
    return _impl().sweep_tree(Path(root), guards=guards, depth=depth,
                              unauth_only=unauth_only, sensitive=sensitive)

"""Patchstack mVDP scope — which WordPress plugins/themes are registered mVDP programs.

Patchstack runs a *managed VDP* directory (https://vdp.patchstack.com/api/database/vdp): a curated
set of software whose vendors opted into a security program. Membership CHANGES VENUE:

  * Patchstack's STANDARD Bug Bounty program excludes several classes/roles — contributor-level
    stored XSS, order/attachment/booking IDOR, SSRF, and the Contributor+ pre-requisite in general.
  * Those same reports ARE accepted as **mVDP submissions** for software that is IN this scope
    (Patchstack guidelines, path ③: "Reports targeting software included in the Patchstack mVDP
    scope, demonstrating measurable security impact. The contributor role remains in scope for
    mVDP submissions ...").

So this module is the single source of truth for "is <slug> an mVDP program?", consulted by:
  * venue.py          — opens the Patchstack-mVDP path for in-scope slugs.
  * pick_targets.py --mvdp — draws a round's targets ONLY from this list.

The data is a snapshot written by `scripts/refresh_mvdp_scope.py` (re-run it to update). A snapshot
goes stale, so load() surfaces the fetched date and callers print it (rule 0-b: a tool that silently
serves stale scope data is the same failure mode as a silent 0).
"""
from __future__ import annotations

import json
from pathlib import Path

from . import config

SCOPE_PATH: Path = config.PLATFORM_DIR / "mvdp_scope.json"


def load() -> dict:
    """Return the whole snapshot dict, or an empty skeleton if it has never been fetched.

    Shape: {source, fetched (YYYY-MM-DD), total_reported, count, programs:[{slug,name,kind,
    active_installation,vendor_contact,maxBounty,platform}, ...]}.
    """
    if not SCOPE_PATH.exists():
        return {"source": "", "fetched": "", "total_reported": 0, "count": 0, "programs": []}
    try:
        return json.loads(SCOPE_PATH.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {"source": "", "fetched": "", "total_reported": 0, "count": 0, "programs": []}


def programs() -> list[dict]:
    return load().get("programs", []) or []


def slug_set() -> set[str]:
    return {p.get("slug", "") for p in programs() if p.get("slug")}


def in_scope(slug: str) -> bool:
    """Is this exact wordpress.org slug a registered Patchstack mVDP program?"""
    if not slug:
        return False
    return slug in slug_set()


def entry(slug: str) -> dict | None:
    for p in programs():
        if p.get("slug") == slug:
            return p
    return None

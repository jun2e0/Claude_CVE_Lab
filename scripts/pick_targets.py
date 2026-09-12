#!/usr/bin/env python
"""Pick vulnerability-prone WordPress plugins to scan.

Instead of the hardened mega-popular plugins, target the profile that actually
yields findings: feature-heavy add-on categories at MODERATE install counts
(real code + real usage, but far less security scrutiny) — e.g. lastudio
(Elementor addon, ~10k installs).

Two intake modes:
  * default (high-risk categories): query several vuln-rich category search
    terms, keep plugins in the install band, drop already-scanned.
  * --all (whole directory): enumerate the plugin directory by `browse`
    (updated|new|popular|top-rated) instead of categories. `updated`/`new` target
    freshly-changed / newly-published plugins (current code + least scrutiny =
    highest live-bug odds) and remove the category blind spot.

Selection within the collected band pool:
  * default: lowest install count first (less scrutiny first).
  * --random: uniformly random sample within the band (use --seed to reproduce).

--band-scan: cheap intake for HIGH install bands
  Enumerating the whole directory to find a high band is almost all waste - 90% of the directory
  sits under 1,000 installs, so a 50k+ band is ~1% of what you page through. `browse=popular` is
  install-ordered in practice, so this mode pages it at per_page=250 and stops once whole pages
  fall below --min. Measured 2026-07-30 for the 50k-2M band: 7 API calls collected 773/773 band
  members, versus 687 calls for the whole-directory sweep - same set, nothing missing.
  It only applies to install-ordered listings, so it refuses --browse updated|new.

  Note this changes the enumeration ORDER, not the selection: every band member found is still a
  candidate and --random still samples uniformly among them. It is not the same thing as targeting
  popular plugins (which this file argues against above) - that would mean picking BY popularity.

Usage (the standard round is just the band the user asked for, plus --auto):
  python scripts/pick_targets.py --count 20 --min 5000  --max 50000   --random --seed 7 --auto
  python scripts/pick_targets.py --count 20 --min 50000 --max 2000000 --random --seed 7 --auto

  # explicit intake, if you want to override what --auto would choose
  python scripts/pick_targets.py --count 20 --min 1000 --max 100000 --all --browse updated --random
  python scripts/pick_targets.py --count 20 --min 50000 --max 2000000 --all --random --band-scan

--count defaults to 20 because that is exactly what engine-1 reads: tier1 8 + tier2 12. Tier 3
(recon only) was retired 2026-07-30 after producing 0 of the first 110 confirmed findings, so
asking for more targets than the read buckets hold now shows up as NOT COVERED in the review plan.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import random
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    # stderr too: argparse errors and the '# ...' progress lines go there, and a cp949 console
    # turns Korean into mojibake otherwise (CLAUDE.md platform notes).
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from rt import wporg, kb, config, wordfence  # noqa: E402

# Categories historically rich in WordPress plugin vulnerabilities.
CATEGORIES = [
    # diverse vuln backgrounds: forms/import (SQLi,upload), access/auth (BAC,privesc),
    # redirect/URL (open-redirect), db/code (SQLi,RCE), media (LFI,upload)
    "quiz survey builder", "wp all import", "product feed", "wishlist compare",
    "redirect manager", "url shortener", "database manager", "code snippets",
    "activity log audit", "two factor login", "user role editor",
    "content restriction membership", "ajax live search", "image optimizer",
    "watermark image", "qr code generator", "webhook automation", "sms notification",
    "store locator map", "video embed", "frontend dashboard", "custom admin menu",
    "bulk edit", "duplicate post", "media replace", "advanced custom form",
    # --- 2026-07-25 expansion: the original 26 categories' 10k-1M pools were exhausted;
    # add further vuln-rich categories (frontend submission, upload, access control, payment,
    # file ops, user content) to open a fresh unscanned pool.
    "lms learning management", "booking appointment reservation", "event calendar management",
    "forum community", "photo gallery", "job board listing", "business directory",
    "real estate property", "donation crowdfunding", "backup migration", "file manager",
    "popup builder", "social login", "email newsletter", "poll voting",
    "review testimonial", "chat live support", "invoice billing", "table builder",
    "slider carousel", "landing page builder", "cookie consent gdpr",
    "maintenance mode coming soon", "custom post type", "form builder",
]


def already_have() -> set[str]:
    """Slugs already downloaded or recorded, to avoid re-scanning.

    Measured 2026-07-27: this cost 104s, of which kb.load_failed() alone was 103s
    for 13,580 shard files - and all we want from those records is one field,
    `target`. That full parse happened on EVERY round.

    So the slug set is cached and keyed on the KB's shape: the record COUNT plus
    the newest mtime in each shard directory.

    Measured again 2026-07-30: the full rebuild is now ~240s over 25,600 shards, and EVERY round
    changes the KB, so the key always missed and every selection paid four minutes. The cache is
    therefore INCREMENTAL: on a key miss only the shards newer than the cached watermark are
    parsed and unioned in. That is sound because this set only ever grows - a plugin that was
    scanned stays scanned, and mark_manual_fp() moving a record from findings/ to failed/ does not
    un-scan it. A full rebuild still happens when there is no usable cache.
    """
    have = {p.name for p in config.PLUGINS_DIR.iterdir() if p.is_dir()}

    dirs = [config.KNOWLEDGE_DIR / "findings", config.KNOWLEDGE_DIR / "failed"]
    key_parts, files, watermark = [], [], {}
    for d in dirs:
        fs = list(d.glob("*.json")) if d.is_dir() else []
        files.append(fs)
        newest = max((f.stat().st_mtime for f in fs), default=0.0)
        watermark[d.name] = newest
        key_parts.append(f"{d.name}:{len(fs)}:{newest:.0f}")
    key = "|".join(key_parts)

    cp = config.WORKSPACE / ".cache" / "directory" / "scanned_slugs.json"
    slugs: set[str] = set()
    prev_mark: dict[str, float] = {}
    if cp.exists():
        try:
            blob = json.loads(cp.read_text(encoding="utf-8"))
            if blob.get("key") == key:
                return have | set(blob["slugs"])
            # key miss -> reuse what we already know and only read what is newer
            slugs = set(blob.get("slugs") or [])
            prev_mark = blob.get("watermark") or {}
        except Exception as e:  # noqa: BLE001
            print(f"# warn: slug cache unreadable ({e}); rebuilding", file=sys.stderr)

    t0, parsed = time.time(), 0
    for d, fs in zip(dirs, files):
        since = float(prev_mark.get(d.name, 0.0)) if slugs else 0.0
        for f in fs:
            try:
                if since and f.stat().st_mtime <= since:
                    continue
                slugs.add(json.loads(f.read_text(encoding="utf-8")).get("target"))
                parsed += 1
            except Exception:  # noqa: BLE001, S112
                continue
    slugs.discard(None)
    cp.parent.mkdir(parents=True, exist_ok=True)
    cp.write_text(json.dumps({"key": key, "watermark": watermark, "slugs": sorted(slugs)}),
                  encoding="utf-8")
    mode = "incremental" if prev_mark else "full rebuild"
    print(f"# scanned-slug set: {mode}, parsed {parsed} of "
          f"{sum(len(f) for f in files)} KB records in {time.time()-t0:.0f}s "
          f"-> {len(slugs)} slugs cached", file=sys.stderr)
    return have | slugs


def last_touched() -> dict[str, float]:
    """When did WE last look at each plugin? (download dir mtime, else newest report mtime)

    Used by --auto to top a drained band up with plugins whose UPSTREAM code has moved since our
    last look. A band that has been fully scanned once is not permanently finished: measured
    2026-07-30, 134 of the 773 plugins in the 50k-2M band had been updated upstream within a week.
    """
    seen: dict[str, float] = {}
    if config.PLUGINS_DIR.is_dir():
        for d in config.PLUGINS_DIR.iterdir():
            if d.is_dir():
                seen[d.name] = d.stat().st_mtime
    reports = config.PLATFORM_DIR / "reports"
    if reports.is_dir():
        for f in reports.glob("*.md"):
            m = re.match(r"(.+)_([0-9][^_]*)\.md$", f.name)
            if not m:
                continue
            slug, mt = m.group(1), f.stat().st_mtime
            if mt > seen.get(slug, 0.0):
                seen[slug] = mt
    return seen


def updated_since_our_scan(plugins: list[dict], mn: int, mx: int) -> list[dict]:
    """Band members whose upstream last_updated is newer than the day we last looked at them.

    Plugins we have never downloaded at all also qualify - there is nothing local to compare, so
    they are simply un-looked-at.
    """
    touched = last_touched()
    out, seen = [], set()
    for p in plugins:
        slug = p.get("slug", "")
        installs = int(p.get("active_installs", 0) or 0)
        if not slug or slug in seen or not (mn <= installs <= mx):
            continue
        upstream = (p.get("last_updated") or "")[:10]
        if not upstream:
            continue
        ours = touched.get(slug)
        if ours is None:
            reason = "never-downloaded"
        elif upstream > dt.date.fromtimestamp(ours).isoformat():
            reason = "updated-upstream"
        else:
            continue
        seen.add(slug)
        out.append({"slug": slug, "installs": installs, "name": p.get("name", "")[:40],
                    "updated": upstream, "author_profile": p.get("author_profile", ""),
                    "cat": f"rescan:{reason}"})
    return out


def _consider(p: dict, cat: str, seen: dict, skip: set, mn: int, mx: int) -> None:
    slug = p.get("slug", "")
    installs = int(p.get("active_installs", 0) or 0)
    if not slug or slug in seen or slug in skip:
        return
    if mn <= installs <= mx:
        seen[slug] = {"slug": slug, "installs": installs,
                      "name": p.get("name", "")[:40],
                      "updated": p.get("last_updated", "")[:10],
                      "author_profile": p.get("author_profile", ""),
                      "cat": cat}


def freshness_cutoff(max_age_years: float) -> str:
    """ISO date `max_age_years` ago from today; a pool member updated on/after it is 'fresh'."""
    days = int(round(max_age_years * 365.25))
    return (dt.date.today() - dt.timedelta(days=days)).isoformat()


def apply_freshness(pool: list[dict], cutoff_iso: str) -> tuple[list[dict], list[dict], list[dict]]:
    """Split a pool into (fresh, stale, unknown-age) by each record's 'updated' (YYYY-MM-DD).

    Unknown/unparseable dates are NOT kept: the VDP rule needs a plugin PROVABLY updated within the
    window, and the directory listing always carries last_updated, so a blank is an anomaly to drop
    loudly rather than pass through (rule 0-b: a silent keep would smuggle a stale plugin back in).
    """
    fresh, stale, unknown = [], [], []
    for r in pool:
        d = (r.get("updated") or "")[:10]
        if len(d) == 10 and d[4] == "-" and d[7] == "-":
            (fresh if d >= cutoff_iso else stale).append(r)
        else:
            unknown.append(r)
    return fresh, stale, unknown


def collect_categories(skip: set, mn: int, mx: int) -> dict:
    """High-risk category intake (the default)."""
    seen: dict[str, dict] = {}
    for term in CATEGORIES:
        try:
            for p in wporg.search_plugins(search=term, per_page=60):
                _consider(p, term, seen, skip, mn, mx)
        except Exception as e:  # noqa: BLE001
            print(f"# warn: '{term}' query failed: {e}", file=sys.stderr)
    return seen


INSTALL_ORDERED_BROWSE = ("popular", "top-rated")
BAND_SCAN_PER_PAGE = 250          # API accepts 250 and silently caps 500 -> 250 (measured)
BAND_SCAN_MARGIN = 3              # pages fully below --min before we believe the band is done


def _cache_path(browse: str, pages: int, per_page: int = 100,
                stop_below: int | None = None) -> Path:
    """Cache file name carries every discriminator, so two intake modes never share a file."""
    name = f"{browse}_{pages}"
    if per_page != 100:
        name += f"_pp{per_page}"
    if stop_below:
        name += f"_band{stop_below}"
    return config.WORKSPACE / ".cache" / "directory" / f"{name}.json"


def should_stop_paging(page_installs: list[int], stop_below: int | None,
                       streak: int, margin: int = BAND_SCAN_MARGIN) -> tuple[bool, int]:
    """Early-exit decision for an install-ordered listing. Pure, so it is unit-testable.

    Returns (stop?, new_streak). A page whose HIGHEST install count is already under the band
    floor cannot contain band members; `margin` such pages in a row end the sweep. The margin
    exists because `popular` is a popularity score, not a strict sort, so one dip is not proof.
    """
    if not stop_below:
        return False, 0
    if not page_installs:
        return True, streak
    streak = streak + 1 if max(page_installs) < stop_below else 0
    return streak >= margin, streak


def fetch_directory(browse: str, pages: int, ttl_hours: float,
                    refresh: bool, per_page: int = 100,
                    stop_below: int | None = None) -> tuple[list[dict], str]:
    """Raw wordpress.org directory listing for `browse`, with a TTL cache.

    Measured 2026-07-27: ~2.0s per page, so the default --pages 200 costs ~6.7
    minutes of purely repeated work when several rounds run the same day. The
    listing (slug / installs / last_updated) barely moves hour to hour, so it is
    cached here.

    ONLY the raw listing is cached. The already-scanned exclusion is always read
    live from the KB by the caller, so a stale cache can never hand back a plugin
    that has since been scanned.

    Returns (plugins, source) where source describes what actually happened - the
    caller prints it, because a tool that silently serves stale data is the same
    failure mode as protocol rule 0-b.
    """
    cp = _cache_path(browse, pages, per_page, stop_below)
    if not refresh and cp.exists():
        try:
            blob = json.loads(cp.read_text(encoding="utf-8"))
            age_h = (time.time() - blob["fetched_at"]) / 3600.0
            if age_h < ttl_hours:
                return blob["plugins"], (f"cache {cp.name}, age {age_h:.1f}h "
                                         f"(< ttl {ttl_hours}h), {len(blob['plugins'])} plugins")
        except Exception as e:  # noqa: BLE001
            print(f"# warn: cache unreadable ({e}); refetching", file=sys.stderr)

    plugins: list[dict] = []
    t0, calls, streak, stopped_early = time.time(), 0, 0, False
    for page in range(1, pages + 1):
        try:
            batch = wporg.query_plugins(browse=browse, per_page=per_page, page=page)
        except Exception as e:  # noqa: BLE001
            print(f"# warn: browse={browse} page={page} failed: {e}", file=sys.stderr)
            break
        calls += 1
        if not batch:
            break  # ran off the end of the directory
        plugins.extend(batch)
        stop, streak = should_stop_paging(
            [int(p.get("active_installs", 0) or 0) for p in batch], stop_below, streak)
        if stop:
            stopped_early = True
            break

    cp.parent.mkdir(parents=True, exist_ok=True)
    slim = [{"slug": p.get("slug", ""), "active_installs": p.get("active_installs", 0),
             "name": p.get("name", "")[:60], "last_updated": p.get("last_updated", ""),
             "author_profile": p.get("author_profile", "")}
            for p in plugins]
    cp.write_text(json.dumps({"fetched_at": time.time(), "browse": browse, "pages": pages,
                              "per_page": per_page, "stop_below": stop_below,
                              "plugins": slim}), encoding="utf-8")
    how = (f"fetched {len(slim)} plugins in {calls} API call(s), {time.time()-t0:.0f}s "
           f"-> cached {cp.name}")
    if stopped_early:
        how += (f" [band-scan: stopped after {BAND_SCAN_MARGIN} pages entirely below "
                f"{stop_below} installs]")
    return slim, how


def collect_all(skip: set, mn: int, mx: int, browse: str, pages: int,
                ttl_hours: float = 6.0, refresh: bool = False,
                per_page: int = 100, stop_below: int | None = None) -> tuple[dict, str]:
    """Whole-directory intake via `browse` pagination (--all)."""
    plugins, source = fetch_directory(browse, pages, ttl_hours, refresh, per_page, stop_below)
    seen: dict[str, dict] = {}
    for p in plugins:
        _consider(p, f"browse:{browse}", seen, skip, mn, mx)
    return seen, source


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--count", type=int, default=20,
                    help="targets per round (default 20 = the engine-1 read buckets, "
                         "tier1 8 + tier2 12; tier 3 was retired 2026-07-30)")
    # NO DEFAULTS ON PURPOSE (user directive 2026-07-30): the install band is the user's call.
    # A default here is how a round silently gets targets nobody asked for, so the tool refuses
    # to run without both bounds - see the check right after parse_args().
    ap.add_argument("--min", type=int, default=None, help="min active installs (REQUIRED - ask the user)")
    ap.add_argument("--max", type=int, default=None, help="max active installs (REQUIRED - ask the user)")
    ap.add_argument("--all", action="store_true",
                    help="draw from the whole directory (browse) instead of high-risk categories")
    ap.add_argument("--browse", default="updated",
                    choices=["updated", "new", "popular", "top-rated"],
                    help="--all intake order (default: updated = freshly-changed plugins)")
    ap.add_argument("--pages", type=int, default=40,
                    help="--all: directory pages to scan for the band pool (per_page=100)")
    ap.add_argument("--random", action="store_true",
                    help="pick uniformly at random within the band instead of lowest-installs-first")
    ap.add_argument("--seed", type=int, default=None, help="RNG seed for --random (reproducible)")
    ap.add_argument("--include-scanned", action="store_true")
    ap.add_argument("--out", action="store_true",
                    help="also write the clean slug list to scripts/_slugs_<date>_s<seed>.txt. "
                         "The seed is in the name on purpose: both collaborators date-stamp round "
                         "files and both run rounds on the same days, so _slugs_<date>.txt is a "
                         "name two people write independently - and on 2026-08-04 one such file was "
                         "silently replaced by the other researcher's targets. Refuses to overwrite "
                         "different contents.")
    ap.add_argument("--cache-ttl", type=float, default=6.0, metavar="HOURS",
                    help="--all: reuse the cached directory listing if younger than this "
                         "(default 6). The listing costs ~2s/page, so --pages 200 is ~6.7min "
                         "of repeated work when several rounds run the same day.")
    ap.add_argument("--refresh", action="store_true",
                    help="--all: ignore the cached listing and refetch from wordpress.org")
    ap.add_argument("--band-scan", action="store_true",
                    help="--all: cheap intake for HIGH bands. Pages an install-ordered listing "
                         f"(popular/top-rated) at per_page={BAND_SCAN_PER_PAGE} and stops after "
                         f"{BAND_SCAN_MARGIN} pages entirely below --min. Measured: 7 API calls vs "
                         "687 for the 50k-2M band, same 773 plugins. Implies --browse popular "
                         "unless you name another install-ordered order.")
    ap.add_argument("--auto", action="store_true",
                    help="THE STANDARD ROUND SWITCH: derive everything from --min/--max. Implies "
                         "--all, and picks the intake by the band floor (>=1000 -> --band-scan, "
                         "below that -> browse=updated, where a band-scan would have to page the "
                         "whole directory anyway). If the unscanned pool cannot fill --count "
                         "because the band was already swept, it tops up with band members whose "
                         "UPSTREAM code changed since we last looked, and says so.")
    ap.add_argument("--max-age-years", type=float, default=None, metavar="YEARS",
                    help="drop band members whose wordpress.org last_updated is older than YEARS "
                         "(and any whose date is missing/unparseable). VDP eligibility filter: "
                         "Patchstack does not accept plugins abandoned for 3+ years. Off by default; "
                         "--vdp turns it on at 3.")
    ap.add_argument("--vdp", action="store_true",
                    help="VDP-mode marker: applies the freshness filter (implies --max-age-years 3 "
                         "unless you pass your own). ALWAYS pass this when the session asked for "
                         "'vdp모드' - two confirmed findings on 2019/2020 plugins were wasted for "
                         "being 3+ years stale (2026-08-19), so the filter is machine-enforced here.")
    ap.add_argument("--mvdp", action="store_true",
                    help="mVDP-mode: draw targets ONLY from the Patchstack managed-VDP directory "
                         "(platforms/<platform>/mvdp_scope.json) instead of the wordpress.org "
                         "directory. Pass this when the session asked for 'mvdp모드'. In this mode "
                         "the install band is OPTIONAL (user directive 2026-08-21: pick from the "
                         "whole mVDP list; a band, if given, just filters it). No freshness filter "
                         "(the mVDP list has no last_updated and is a curated-active set). The point "
                         "of mVDP targets is that in-scope software accepts contributor-level XSS / "
                         "IDOR / SSRF etc. as mVDP submissions - venue.py detects membership. "
                         "Refresh the list with: python scripts/refresh_mvdp_scope.py")
    ap.add_argument("--wordfence", action="store_true",
                    help="Wordfence-mode marker ('wordfence모드'). Same wordpress.org intake and the "
                         "SAME band-question rule as the base/VDP modes (the band is still the USER's "
                         "call - the mVDP band-optional exception does NOT apply). It (1) drops "
                         "out-of-scope Wordfence vendors (Automattic/Yoast/Google/Facebook/SiteGround) "
                         "from the pool, (2) prints the Wordfence scope crosshair - which vuln classes "
                         "are in scope at this band+tier - to copy into the round report, and (3) does "
                         "NOT apply a freshness filter (Wordfence assigns CVEs regardless of plugin "
                         "age). Pair with --count 10 for the VDP-style fan-out. venue.py applies the "
                         "matching submit gate (--wf-tier).")
    ap.add_argument("--wf-tier", default="standard", choices=["standard", "resourceful", "1337"],
                    help="Wordfence researcher tier for the crosshair's 'All Other' floor "
                         "(standard 50,000 / resourceful 10,000 / 1337 500). Default standard "
                         "(the user's tier, 2026-09-12). High Threat (>=25) and Common & Dangerous "
                         "(>=500) do not depend on tier.")
    args = ap.parse_args()

    # --vdp implies the 3-year freshness filter unless the caller set an explicit age.
    if args.vdp and args.max_age_years is None:
        args.max_age_years = 3.0

    # The band is the user's decision, never mine. Standing instruction 2026-07-30:
    #   "if the session just says 'diagnose', do NOT pick targets yourself - ask for the
    #    install range first."
    # EXCEPTION (2026-08-21 user directive): --mvdp draws from the fixed, curated mVDP list, so the
    # band is OPTIONAL there - "mvdp모드로 진단해줘" alone picks from the whole list; a band, if
    # given, just filters it. The band-question hard rule exists to stop me picking arbitrary
    # targets out of the 68k-plugin directory, which does not apply to a 1.2k curated set.
    if args.mvdp:
        # No band given -> default the FLOOR to 1, not 0. The mVDP directory lists premium / off-repo
        # software (Elementor Pro, ConvertPlus, JetEngine, ...) at 0 active installs, and our
        # download-based pipeline 404s on those (measured 2026-08-21: 4/10 picks were 0-install off-repo).
        # installs>=1 is a reliable proxy for "on the wordpress.org free repo, so downloadable". Pass
        # --min 0 explicitly to include the off-repo entries anyway.
        args.mvdp_default_floor = (args.min is None)
        if args.min is None:
            args.min = 1
        if args.max is None:
            args.max = 10 ** 12
    elif args.min is None or args.max is None:
        ap.error(
            "install band missing. The band is the USER's call - do not guess it and do not "
            "start a round without it.\n"
            "  If the request was just '진단해줘' with no range: ASK FIRST, e.g.\n"
            "    \"진단할 활성 설치수 범위를 알려주세요 (예: 5000~50000).\"\n"
            "  Then pass it: --min <low> --max <high>   (add --auto for the standard intake)")
    if args.min > args.max:
        ap.error(f"--min {args.min} is above --max {args.max}")

    if args.auto and not args.mvdp:
        args.all = True
        # A band floor of >=1000 sits shallow in an install-ordered listing (measured: 1,000
        # installs is ~page 24 at per_page=250), so the cheap intake applies. Below 1,000 the band
        # IS 90% of the directory, so there is nothing to skip and freshness ordering is better.
        if args.min >= 1000:
            args.band_scan = True
        elif "--browse" not in sys.argv:
            args.browse = "updated"

    per_page, stop_below = 100, None
    if args.band_scan:
        if not args.all:
            ap.error("--band-scan only applies to the --all (whole-directory) intake")
        # Early exit is only sound on an install-ordered listing.
        if args.browse == "updated" and "--browse" not in sys.argv:
            args.browse = "popular"          # the flag's own default
        if args.browse not in INSTALL_ORDERED_BROWSE:
            ap.error(f"--band-scan needs an install-ordered listing "
                     f"({'|'.join(INSTALL_ORDERED_BROWSE)}); browse={args.browse} is not one, so "
                     "stopping early would silently drop band members")
        per_page, stop_below = BAND_SCAN_PER_PAGE, args.min
        if "--pages" not in sys.argv:
            args.pages = 60                  # the sweep ends itself long before this

    skip = set() if args.include_scanned else already_have()

    listing: list[dict] = []
    if args.mvdp:
        # Targets come from the Patchstack managed-VDP directory only (no wordpress.org fetch, no
        # freshness filter - the list has no last_updated and is curated-active).
        from rt import mvdp as mvdp_mod
        scope = mvdp_mod.load()
        seen = {}
        for p in mvdp_mod.programs():
            slug = p.get("slug", "")
            installs = int(p.get("active_installation", 0) or 0)
            if not slug or slug in skip or slug in seen:
                continue
            if args.min <= installs <= args.max:
                seen[slug] = {"slug": slug, "installs": installs,
                              "name": (p.get("name", "") or "")[:40],
                              "updated": "", "cat": "mvdp"}
        if not scope.get("programs"):
            ap.error("mVDP scope file is empty/missing - run: python scripts/refresh_mvdp_scope.py")
        intake = f"patchstack-mvdp(fetched {scope.get('fetched', '?')})"
        if args.max_age_years is not None:
            print("# note: --vdp/--max-age-years has no effect in --mvdp mode (the mVDP list carries "
                  "no last_updated; it is a curated-active set)", file=sys.stderr)
        if getattr(args, "mvdp_default_floor", False):
            print("# mvdp: no band given -> default floor installs>=1 (skips 0-install off-repo/premium "
                  "entries our download pipeline 404s on; pass --min 0 to include them)", file=sys.stderr)
        print(f"# mvdp scope: {scope.get('count', 0)} programs (fetched {scope.get('fetched', '?')}; "
              f"refresh: python scripts/refresh_mvdp_scope.py)", file=sys.stderr)
    elif args.all:
        listing, src = fetch_directory(args.browse, args.pages, args.cache_ttl, args.refresh,
                                       per_page, stop_below)
        seen = {}
        for p in listing:
            _consider(p, f"browse:{args.browse}", seen, skip, args.min, args.max)
        intake = f"all/browse={args.browse}" + ("/band-scan" if args.band_scan else "")
        print(f"# directory: {src}")
    else:
        seen = collect_categories(skip, args.min, args.max)
        intake = "high-risk categories"

    pool = list(seen.values())

    # VDP freshness filter (Patchstack drops plugins abandoned 3+ years): keep only band members
    # PROVABLY updated within the window. Announced loudly - a silent selection change hides coverage
    # (CLAUDE.md coverage discipline #5). Applied before the top-up count check so a drained-by-age
    # band tops up correctly, and the top-up is filtered the same way below.
    # Never freshness-filter in --mvdp mode: those records carry no last_updated, so every one would
    # fall into 'unknown-age' and be dropped, emptying the pool.
    cutoff = (freshness_cutoff(args.max_age_years)
              if (args.max_age_years is not None and not args.mvdp) else None)
    if cutoff is not None:
        pool, stale, unknown = apply_freshness(pool, cutoff)
        print(f"# freshness{' [VDP]' if args.vdp else ''}: --max-age-years {args.max_age_years:g} "
              f"-> keep last_updated >= {cutoff}; dropped {len(stale)} stale + {len(unknown)} "
              f"unknown-age from the band pool", file=sys.stderr)

    # A band that was already swept is not permanently finished - the code upstream keeps moving.
    # Only --auto does this, and it always reports the switch (silent method changes hide coverage
    # loss: see the coverage discipline note in CLAUDE.md).
    if args.auto and len(pool) < args.count and listing:
        have_slugs = {r["slug"] for r in pool}
        topup = [r for r in updated_since_our_scan(listing, args.min, args.max)
                 if r["slug"] not in have_slugs]
        if cutoff is not None:
            topup, _tstale, _tunknown = apply_freshness(topup, cutoff)
        print(f"# auto: only {len(pool)} unscanned plugin(s) left in this band; topping up with "
              f"{len(topup)} whose upstream code changed since we last looked "
              f"(reason is in each row's tag)", file=sys.stderr)
        pool += topup

    # Wordfence mode: print the scope crosshair (which classes are in scope at this band+tier -
    # copy it into the round report, coverage discipline #5) and drop out-of-scope vendors from the
    # pool. Applied AFTER top-up so top-up rows are filtered too. Vendor detection needs author info
    # in the listing; a listing served from an old cache (pre-author_profile) can't be filtered, so
    # that case is announced rather than silently passing an out-of-scope vendor through (rule 0-b).
    if args.wordfence:
        print(wordfence.render_crosshair(args.min, args.max, args.wf_tier), file=sys.stderr)
        had_author = any(r.get("author_profile") for r in pool)
        kept, dropped = [], []
        for r in pool:
            vendor = wordfence.is_oos_vendor(r.get("author_profile", ""))
            (dropped if vendor else kept).append((r, vendor))
        pool = [r for r, _ in kept]
        if dropped:
            names = ", ".join(sorted({v for _, v in dropped}))
            print(f"# wordfence: dropped {len(dropped)} out-of-scope-vendor plugin(s) from the pool "
                  f"({names})", file=sys.stderr)
        elif pool and not had_author:
            print("# wordfence: ⚠ this listing carries no author info (old cache) so the vendor "
                  "filter could not run — pass --refresh to refetch with author profiles",
                  file=sys.stderr)

    if args.random:
        if args.seed is not None:
            random.seed(args.seed)
        random.shuffle(pool)
        picked = pool[:args.count]
        order = "random"
    else:
        picked = sorted(pool, key=lambda x: x["installs"])[:args.count]
        order = "lowest-installs-first"

    band_label = ("installs >=1 (all downloadable)"
                  if (getattr(args, "mvdp_default_floor", False) and args.max == 10 ** 12)
                  else f"installs {args.min}-{args.max}")
    print(f"# {len(picked)}/{len(pool)} targets ({band_label}, "
          f"intake={intake}, order={order})", file=sys.stderr)
    for r in picked:
        print(f"# {r['installs']:>7}  {r['updated']}  {r['cat']:<22} {r['name']}", file=sys.stderr)
        print(r["slug"])

    if args.out:
        from rt import roundfiles
        body = "".join(r["slug"] + "\n" for r in picked)
        try:
            path = roundfiles.write_round_file("slugs", body, seed=args.seed)
        except roundfiles.RoundFileCollision as e:
            print(f"# ERROR: {e}", file=sys.stderr)
            return 3
        print(f"# wrote {path.relative_to(config.WORKSPACE)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

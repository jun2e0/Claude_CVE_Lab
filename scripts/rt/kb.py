"""Knowledge base: persist every result (success AND failure), dedup, learn.

Layout — ONE JSON FILE PER RECORD, sharded into directories, so two researchers
who add DIFFERENT records concurrently touch DIFFERENT files: git auto-merges,
no conflict. Only editing the SAME record (same fingerprint / same catalog key)
can conflict — rare, and it means genuinely the same fact.

  platforms/<platform>/knowledge/
    findings/<id>.json    positive candidates / confirmed   (id = fingerprint)
    failed/<id>.json      false positives + failed dynamic attempts
    sources/<key>.json    catalog of taint sources seen
    sinks/<key>.json      catalog of sinks seen
  core/knowledge/
    patches/<key>.json    class -> patch pattern + examples
    payloads/<key>.json   payloads used in dynamic probes

On re-scan the same record (by id/key) is UPDATED in place (attempts++,
updated_at, history) — never duplicated, never deleted. This is the RAG the
scanner consults on the next run to avoid repeating known false positives and to
surface prior cases for the same plugin/author.

Legacy monolithic `*.json` (a single {entries:[...]} list) are still READ as a
fallback until `migrate_shards()` converts them to per-record files; that keeps a
mid-migration checkout working.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import config
from .rules import PATCH_HINT
from .verifier import VerifiedFinding

# per-record shard directories.  Ecosystem-bound -> platforms/<platform>/knowledge/
FINDINGS_DIR = config.KNOWLEDGE_DIR / "findings"
FAILED_DIR = config.KNOWLEDGE_DIR / "failed"
SOURCES_DIR = config.KNOWLEDGE_DIR / "sources"
SINKS_DIR = config.KNOWLEDGE_DIR / "sinks"
SWEEPS_DIR = config.KNOWLEDGE_DIR / "sweeps"   # engine 8 per-target coverage evidence
# Cross-cutting -> core/knowledge/ (shared across ecosystems)
PATCHES_DIR = config.SHARED_KB_DIR / "patches"
PAYLOADS_DIR = config.SHARED_KB_DIR / "payloads"

# legacy single-file locations, read-only until migrate_shards() renames them away
_LEGACY = {
    FINDINGS_DIR: config.KNOWLEDGE_DIR / "findings.json",
    FAILED_DIR: config.KNOWLEDGE_DIR / "failed.json",
    SOURCES_DIR: config.KNOWLEDGE_DIR / "sources.json",
    SINKS_DIR: config.KNOWLEDGE_DIR / "sinks.json",
    PATCHES_DIR: config.SHARED_KB_DIR / "patches.json",
    PAYLOADS_DIR: config.SHARED_KB_DIR / "payloads.json",
}

STATUS_BY_VERDICT = {
    "confirmed": "Confirmed",
    "likely_true_positive": "Candidate",
    "likely_true_positive_semgrep": "Candidate",
    "likely_true_positive_dataflow": "Candidate",
    "inconclusive_authgated": "Candidate",
    "needs_review": "Candidate",
    "authz_review": "Candidate",
    "likely_false_positive": "FalsePositive",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ------------------------------------------------------------------ shard I/O
def _read_json(path: Path) -> dict | None:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        # tolerate trailing-garbage corruption: parse the first complete value
        try:
            obj, _ = json.JSONDecoder().raw_decode(raw)
            return obj
        except ValueError:
            return None


def _atomic_write(path: Path, obj: dict) -> None:
    """Serialize to a uniquely-named temp then rename over the target, so a reader
    (or a sync client) never sees a half-written file. Retries the WHOLE write on a
    transient lock so a bulk run is never aborted by a single grab."""
    path.parent.mkdir(parents=True, exist_ok=True)
    blob = json.dumps(obj, indent=2, ensure_ascii=False)
    for attempt in range(12):
        tmp = path.with_suffix(path.suffix + f".tmp.{os.getpid()}.{attempt}")
        try:
            tmp.write_text(blob, encoding="utf-8")
            os.replace(tmp, path)
            return
        except (PermissionError, FileNotFoundError, OSError):
            try:
                tmp.unlink()
            except OSError:
                pass
            if attempt == 11:
                raise
            time.sleep(0.3 * (attempt + 1))


def _legacy_entries(dirp: Path) -> list[dict]:
    lp = _LEGACY.get(dirp)
    if lp and lp.exists():
        data = _read_json(lp) or {}
        return [e for e in data.get("entries", []) if e]
    return []


# Parsed-record cache, per shard dir:  str(dirp) -> {name: (mtime, record)}
#
# WHY: pipeline.run_one() calls prior_for_plugin() + known_false_positives() for
# EVERY plugin, and each of those re-parsed every shard.  Measured 2026-07-31 on
# 6,357 findings + 20,603 failed (73.4 MB): ~3.9s per full parse OS-warm, ~5m40s
# cold, so an 18-plugin round paid one cold pass plus ~69s of pure repetition.
# The cost is 27k separate file OPENS, not the byte count.  A single os.scandir()
# over the same files costs 0.05s, so scandir is the change detector and only
# what actually moved gets re-parsed.  Round KB work: ~69s -> 5.05s.
#
# Correctness: the signature is per-FILE (name + mtime), not a directory-wide
# count/watermark, so deletions and in-place edits are both caught — including
# ones made by another process (a collaborator's script, a parallel run).  That
# matters because mark_manual_fp() DELETES from findings/ and writes to failed/;
# a count-only key would miss the pair.  _write_record()/_delete_record() also
# poke the cache directly so a read immediately after a write is correct even on
# filesystems with coarse mtime granularity.
_REC_CACHE: dict[str, dict[str, tuple[float, dict]]] = {}
_DISK_CACHE_WRITTEN: set[str] = set()


def _scan_dir(dirp: Path) -> dict[str, float]:
    """name -> mtime for every *.json, in one scandir pass (no file reads)."""
    out: dict[str, float] = {}
    try:
        with os.scandir(dirp) as it:
            for e in it:
                if not e.name.endswith(".json"):
                    continue
                try:
                    out[e.name] = e.stat().st_mtime
                except OSError:
                    continue
    except (FileNotFoundError, NotADirectoryError, PermissionError):
        pass
    return out


def _disk_cache_path(dirp: Path) -> Path:
    """Where the consolidated cache for `dirp` lives.

    Keyed on the dir's IDENTITY, not just its basename.  Tests redirect
    FINDINGS_DIR/FAILED_DIR at a temp tree but leave config.WORKSPACE alone, so a
    basename-only key made a 1-record tmp/failed/ overwrite the real 24k-record
    cache — silently.  Nothing errored; every later round just paid a cold re-read
    of 24k shards (measured 2026-08-05: >13 min before the first line of output).
    A redirected dir now caches INSIDE its own tree, so it dies with the temp tree
    and can never reach the real one.
    """
    base = config.WORKSPACE / ".cache" / "kb"
    try:
        dirp.resolve().relative_to(config.WORKSPACE.resolve())
    except (ValueError, OSError):
        return dirp.parent / f".kbcache_{dirp.name}.json"
    return base / f"{config.PLATFORM}_{dirp.name}.json"


def _load_disk_cache(dirp: Path) -> dict[str, tuple[float, dict]]:
    """Warm the in-memory cache from one consolidated file instead of 27k opens.

    Reading the shards individually cold is the round's real startup cost: measured
    2026-07-31 at ~5m40s for 26,960 files / 73.4 MB, because it is 27k separate
    opens, not because it is a lot of bytes.  One consolidated read is seconds.
    This file is only ever a CACHE - the scandir pass below still decides what is
    current, so a stale or corrupt cache costs a re-parse, never a wrong answer.
    """
    p = _disk_cache_path(dirp)
    try:
        blob = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    out: dict[str, tuple[float, dict]] = {}
    for name, pair in (blob.get("records") or {}).items():
        try:
            out[name] = (float(pair[0]), pair[1])
        except (TypeError, ValueError, IndexError):
            continue
    return out


def _save_disk_cache(dirp: Path, cached: dict[str, tuple[float, dict]]) -> None:
    p = _disk_cache_path(dirp)
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(f".tmp.{os.getpid()}")
        tmp.write_text(
            json.dumps({"records": {k: [m, r] for k, (m, r) in cached.items()}}),
            encoding="utf-8",
        )
        os.replace(tmp, p)
    except (OSError, TypeError, ValueError):
        pass  # a cache we cannot write is not an error; the next call re-parses


def _load_all(dirp: Path) -> list[dict]:
    """All records in a shard dir (falls back to the legacy monolith pre-migration).

    Incrementally cached: re-parses only shards whose mtime changed since the last
    call, and forgets ones that disappeared.
    """
    if not dirp.exists():
        return _legacy_entries(dirp)

    current = _scan_dir(dirp)
    key = str(dirp)
    first_touch = key not in _REC_CACHE
    cached = _REC_CACHE.setdefault(key, {})
    if first_touch and not cached:
        cached.update(_load_disk_cache(dirp))

    changed = False
    for name in cached.keys() - current.keys():   # deleted since last call
        cached.pop(name, None)
        changed = True

    for name, mtime in current.items():
        hit = cached.get(name)
        if hit is not None and hit[0] == mtime:
            continue
        r = _read_json(dirp / name)
        if r:
            cached[name] = (mtime, r)
        else:
            cached.pop(name, None)
        changed = True

    # Rewrite the consolidated cache at most ONCE per process per dir.  A round keeps
    # writing records, and re-serializing 73 MB after every one of them would cost more
    # than it saves; letting the file lag is harmless because the scandir pass above
    # re-parses whatever drifted (a round moves only a few hundred records).
    if changed and key not in _DISK_CACHE_WRITTEN:
        _DISK_CACHE_WRITTEN.add(key)
        _save_disk_cache(dirp, cached)

    # Hand out shallow copies: callers (mark_manual_fp, apply_dynamic) set top-level
    # keys on the records they get back, and before the cache existed that could not
    # affect anyone else.  Copying keeps that true.  Measured 0.05s for 27k records.
    recs = [dict(rec) for _, rec in cached.values()]
    if not recs:
        recs = _legacy_entries(dirp)
    return recs


def invalidate_cache() -> None:
    """Drop the parsed-record cache (tests, and any caller doing out-of-band writes)."""
    _REC_CACHE.clear()
    _DISK_CACHE_WRITTEN.clear()


def _read_record(dirp: Path, key: str) -> dict | None:
    p = dirp / f"{key}.json"
    return _read_json(p) if p.exists() else None


def _write_record(dirp: Path, key: str, record: dict) -> None:
    path = dirp / f"{key}.json"
    _atomic_write(path, record)
    # Keep the cache honest without waiting for an mtime tick (see _REC_CACHE).
    cached = _REC_CACHE.get(str(dirp))
    if cached is not None:
        try:
            cached[path.name] = (path.stat().st_mtime, json.loads(json.dumps(record)))
        except (OSError, TypeError, ValueError):
            cached.pop(path.name, None)


def _delete_record(dirp: Path, key: str) -> None:
    try:
        (dirp / f"{key}.json").unlink()
    except OSError:
        pass
    cached = _REC_CACHE.get(str(dirp))
    if cached is not None:
        cached.pop(f"{key}.json", None)


def _catalog_key(key_fields: dict) -> str:
    s = "|".join(f"{k}={key_fields[k]}" for k in sorted(key_fields))
    return hashlib.sha256(s.encode("utf-8")).hexdigest()[:16]


# --------------------------------------------------------------------- learning
def load_findings() -> list[dict]:
    return _load_all(FINDINGS_DIR)


def load_failed() -> list[dict]:
    return _load_all(FAILED_DIR)


def known_false_positives() -> set[str]:
    """Fingerprints previously judged FalsePositive — suppress/deprioritize."""
    return {e["id"] for e in load_failed() if e.get("status") == "FalsePositive" and e.get("id")}


def prior_for_plugin(slug: str) -> list[dict]:
    return [e for e in load_findings() + load_failed() if e.get("target") == slug]


def candidates_for_plugin(slug: str) -> list[dict]:
    """Positive candidates (findings) for a plugin, for dynamic verification."""
    return [e for e in load_findings() if e.get("target") == slug]


def apply_dynamic(entry_id: str, dyn: dict, payload: str = "") -> str:
    """Fold a dynamic (engine 3) result into the stored finding and learn from it.

    confirmed     -> promote to Confirmed
    not_confirmed -> annotate (evidence toward FP) but keep; do not fake safety
    unreached     -> annotate inconclusive
    """
    e = _read_record(FINDINGS_DIR, entry_id)
    if e is None:  # legacy fallback: materialize the record as a shard, then update
        e = next((x for x in load_findings() if x.get("id") == entry_id), None)
    if e is None:
        return "not_found"
    e["dynamic"] = dyn
    e.setdefault("verification", []).append(dyn)
    e["updated_at"] = _now()
    e["attempts"] = e.get("attempts", 1) + 1
    dv = dyn.get("verdict", "unreached")
    e["dynamic_verdict"] = dv
    if dv == "confirmed":
        e["status"] = "Confirmed"
        e["verdict"] = "confirmed"
        e["confidence"] = "high"
    e.setdefault("history", []).append(
        {"at": _now(), "engine": "dynamic", "verdict": dv, "evidence": dyn.get("evidence", "")})
    _write_record(FINDINGS_DIR, entry_id, e)
    if payload:
        record_payload(e.get("vuln_class", ""), payload, dv,
                       f"{e.get('target')}:{e.get('file')}:{e.get('line')}")
    return dv


def mark_manual_fp(target: str, file: str, line: int, reason: str) -> str:
    """Move a manually-reviewed false positive from findings to failed, recording
    WHY (so future scans learn the pattern). Matches by target/file/line.

    Refuses to demote a Confirmed finding, and returns "refused_confirmed" instead.

    That guard exists because of a real loss, not a hypothetical one. target+file+line is not a
    unique key: engine 7 raises its own row at the same file:line as the record a human later
    promotes, so closing the axis row moved BOTH - including a confirmed finding carrying six
    verification entries, an escalation pass and a CVE due-diligence verdict. The round gate then
    printed GATE: PASS with 0 confirmed, i.e. a green light over a deleted finding, which is the
    worst possible failure mode for a closer script. A confirmed record is the most expensive thing
    in this KB; nothing automated should be able to quietly throw one away.
    """
    match = None
    saw_confirmed = False
    for e in load_findings():
        if (e.get("target") == target and e.get("file") == file
                and int(e.get("line", -1)) == int(line)):
            if str(e.get("status", "")).lower() == "confirmed":
                # Skip it and keep looking: a sibling row at the same line (typically the axis row
                # that raised the finding) still needs closing, and stopping here would leave the
                # round gate permanently red.
                saw_confirmed = True
                continue
            match = e
            break
    if not match:
        return "refused_confirmed" if saw_confirmed else "not_found"
    fid = match.get("id")
    _delete_record(FINDINGS_DIR, fid)
    match["status"] = "FalsePositive"
    match["verdict"] = "manual_false_positive"
    match["confidence"] = "high"
    match["manual_review"] = reason
    match["updated_at"] = _now()
    match.setdefault("history", []).append(
        {"at": _now(), "engine": "manual", "verdict": "false_positive", "evidence": reason})
    _write_record(FAILED_DIR, fid, match)
    return "moved"


def record_sweep(slug: str, version: str, stats: dict, kind: str = "plugin") -> str:
    """Persist engine-8 entry-point sweep COVERAGE for one target.

    This is not a finding, it is evidence that the target was looked at. It exists because the
    round gate could not previously distinguish "swept and there was nothing" from "never swept":
    a target with no candidates has no unread candidates, so it was marked OK either way, and ten
    of twenty targets in the 2026-08-04b round passed on that technicality.

    Stored per target (not per finding) and overwritten on re-scan - the newest sweep of a plugin
    is the one that matters, and keeping history here would just duplicate the report files.
    """
    rec = {
        "target": slug,
        "kind": kind,
        "version": version,
        "swept_at": _now(),
        "entry_points": int(stats.get("entry_points", 0)),
        "guarded": len(stats.get("guarded", [])),
        "no_guard": len(stats.get("open", [])),
        "nonce_only": len(stats.get("nonce_only", [])),
        "closures": len(stats.get("closures", [])),
        "sensitive_total": len(stats.get("sensitive", [])),
        "sensitive_unguarded": len([s for s in stats.get("sensitive", []) if not s[3]]),
        "guard_suspects": sorted(stats.get("suspects", {})),
        "error": stats.get("error", ""),
    }
    _write_record(SWEEPS_DIR, slug, rec)
    return "swept"


def load_sweep(slug: str) -> dict | None:
    """The stored engine-8 sweep for one target, or None if it was never swept."""
    return _read_record(SWEEPS_DIR, slug)


def record_payload(vuln_class: str, payload: str, outcome: str, example: str) -> None:
    key = _catalog_key({"vuln_class": vuln_class, "payload": payload})
    e = _read_record(PAYLOADS_DIR, key)
    if e is None:
        e = next((x for x in _legacy_entries(PAYLOADS_DIR)
                  if x.get("vuln_class") == vuln_class and x.get("payload") == payload), None)
    if e is None:
        e = {"vuln_class": vuln_class, "payload": payload, "uses": 0, "outcomes": {}, "examples": []}
    e["uses"] = e.get("uses", 0) + 1
    e.setdefault("outcomes", {})
    e["outcomes"][outcome] = e["outcomes"].get(outcome, 0) + 1
    ex = e.setdefault("examples", [])
    if example not in ex and len(ex) < 10:
        ex.append(example)
    _write_record(PAYLOADS_DIR, key, e)


def summary() -> dict:
    f = load_findings()
    return {
        "findings": len(f),
        "confirmed": sum(1 for e in f if e.get("status") == "Confirmed"),
        "candidates": sum(1 for e in f if e.get("status") == "Candidate"),
        "false_positives": len(load_failed()),
    }


# ---------------------------------------------------------------------- persist
# Reproducibility fields (CLAUDE.md) that a caller may supply via `context`.
_CONTEXT_REPRO = ("wordpress", "php", "docker_image", "plugin_sha256", "os")
# Evidence the ROUND GATE reads back out of the record. These used to be accepted in
# `context` and silently dropped, because _entry_from only ever looked at vf.dynamic /
# vf.verification. On 2026-08-05 that cost a full re-record: elegro-payment was promoted
# with its chaining conclusion and CVE due-diligence passed in `context`, both vanished,
# and coverage_reconcile correctly failed the round with CHAIN-MISSING/CVE-DD-MISSING for
# evidence that had in fact been gathered. Silent drop (rule 0-b) in the KB writer itself.
_CONTEXT_EVIDENCE = ("dynamic", "verification", "cve_due_diligence")
# Descriptive metadata worth keeping on the record for the report/submission.
_CONTEXT_META = ("installs", "cvss", "cvss_vector", "cwe", "venue", "precondition")
_CONTEXT_KNOWN = frozenset(_CONTEXT_REPRO + _CONTEXT_EVIDENCE + _CONTEXT_META)


def _entry_from(vf: VerifiedFinding, context: dict | None) -> dict:
    context = context or {}
    unknown = sorted(set(context) - _CONTEXT_KNOWN)
    if unknown:
        # Loud, not fatal: a typo'd key must not silently discard evidence again.
        print(f"  [kb] WARNING: unknown context key(s) ignored: {', '.join(unknown)}",
              file=sys.stderr)
    # vf wins when it carries the field; context supplements it. verification is a LIST,
    # so the two are concatenated rather than one replacing the other.
    dynamic = vf.dynamic or context.get("dynamic") or {}
    verification = list(vf.verification or []) + list(context.get("verification") or [])
    entry_extra = {k: context[k] for k in _CONTEXT_META + ("cve_due_diligence",)
                   if context.get(k) is not None}
    return {
        **entry_extra,
        "id": vf.fingerprint(),
        "target": vf.plugin,
        "version": vf.version,
        "vuln_class": vf.vuln_class,
        "finding": f"{vf.vuln_class.upper()} via {vf.sink}",
        "status": STATUS_BY_VERDICT.get(vf.verdict, "Candidate"),
        "verdict": vf.verdict,
        "confidence": vf.confidence,
        "severity_hint": vf.severity_hint,
        "file": vf.file,
        "line": vf.line,
        "code": vf.code,
        "source": vf.source,
        "sink": vf.sink,
        "guards": vf.guards,
        "engines": vf.engines,
        "agreement": vf.agreement,
        "rationale": vf.rationale,
        "diff": vf.diff,
        "verification": verification,
        "dynamic": dynamic,
        "patch": PATCH_HINT.get(vf.vuln_class, ""),
        "rule_id": vf.rule_id,
        # reproducibility (CLAUDE.md requirement)
        "wordpress": context.get("wordpress", ""),
        "php": context.get("php", ""),
        "docker_image": context.get("docker_image", ""),
        "plugin_sha256": context.get("plugin_sha256", ""),
        "os": context.get("os", ""),
        "first_seen": _now(),
        "updated_at": _now(),
        "attempts": 1,
        "history": [],
    }


def _upsert(dirp: Path, entry: dict) -> str:
    key = entry["id"]
    e = _read_record(dirp, key)
    if e is None:
        e = next((x for x in _legacy_entries(dirp) if x.get("id") == key), None)
    if e is not None:
        e["attempts"] = e.get("attempts", 1) + 1
        e["updated_at"] = _now()
        e.setdefault("history", []).append(
            {"at": _now(), "verdict": entry["verdict"], "confidence": entry["confidence"]})
        # A dynamically/manually CONFIRMED finding is authoritative: a later static
        # re-scan must not downgrade it back to a candidate.
        locked = e.get("status") == "Confirmed" or e.get("dynamic_verdict") == "confirmed"
        refresh = ("rationale", "verification", "engines", "agreement", "code", "diff")
        if not locked:
            refresh = ("status", "verdict", "confidence") + refresh
        for k in refresh:
            e[k] = entry[k]
        # Evidence and submission metadata were NOT in the refresh list, so on an existing
        # record they could only ever land at first insert - a second write silently kept the
        # old (usually empty) value. That is how elegro-payment's chaining conclusion and CVE
        # due diligence went missing on 2026-08-05 even though both had been gathered: the
        # round gate reported CHAIN-MISSING for evidence the caller had actually supplied.
        # Written only when the incoming value is non-empty, so a plain re-scan (which carries
        # none of this) can never erase what a manual confirmation already established.
        for k in _CONTEXT_EVIDENCE + _CONTEXT_META:
            new = entry.get(k)
            if not new:
                continue
            if k == "dynamic" and isinstance(e.get(k), dict) and isinstance(new, dict):
                e[k] = {**e[k], **new}          # merge, so neither side's keys are dropped
            else:
                e[k] = new
        _write_record(dirp, key, e)
        return "updated"
    _write_record(dirp, key, entry)
    return "added"


def record(vf: VerifiedFinding, context: dict | None = None) -> str:
    """Route a verified finding to findings/ or failed/ and update the catalogs."""
    entry = _entry_from(vf, context)
    target = FAILED_DIR if entry["status"] == "FalsePositive" else FINDINGS_DIR
    action = _upsert(target, entry)
    _catalog_source(vf)
    _catalog_sink(vf)
    _catalog_patch(vf)
    return action


def mark_duplicate_of(entry_id: str, confirmed_id: str, reason: str) -> str:
    """Close a candidate that is a CORRECT detection of an already-confirmed defect.

    Not every open row is either a false positive or a new finding. When several engines see the
    same defect from different angles they raise rows at different lines - registration site,
    handler entry, the guard itself - and only one of them gets promoted. The others are true
    positives; they are just not separate vulnerabilities.

    Before this existed the only closer was mark_manual_fp(), so those rows got filed as FALSE
    positives to make the gate green. That is actively harmful: failed/ is the RAG the scanner
    consults to suppress known-bad patterns on the next run, so mislabelling a correct detection
    teaches the toolkit to stay quiet about the very shape it got right. Found 2026-08-05, when
    fixing the woocommerce_api_ blind spot made engines 4 and 8 raise two new (correct) rows for
    the elegro-payment IPN bypass that was already confirmed at another line.

    The record stays in findings/ as a Candidate carrying a manual_review note, which is what the
    round gate reads as "a human resolved this" - so it is honest in both directions: not counted
    as a second finding, not slandered as a false positive.
    """
    rec = _read_record(FINDINGS_DIR, entry_id)
    if rec is None:
        return "not_found"
    if str(rec.get("status", "")).lower() == "confirmed":
        return "refused_confirmed"      # never quietly reclassify the confirmed record itself
    target = _read_record(FINDINGS_DIR, confirmed_id)
    if target is None:
        return "target_not_found"
    if str(target.get("status", "")).lower() != "confirmed":
        return "target_not_confirmed"   # a duplicate must point at something actually settled
    rec["duplicate_of"] = confirmed_id
    rec["manual_review"] = f"duplicate of {confirmed_id} (same defect, confirmed there): {reason}"
    rec["updated_at"] = _now()
    rec.setdefault("history", []).append(
        {"at": _now(), "engine": "manual", "verdict": "duplicate",
         "evidence": f"same defect as {confirmed_id}: {reason}"})
    _write_record(FINDINGS_DIR, entry_id, rec)
    return "linked"


def promote(vf: VerifiedFinding, context: dict | None = None) -> dict:
    """Confirm a finding an engine ALREADY raised at this location, upgrading that record in place.

    Use this instead of record() whenever the finding started life as an engine candidate - which,
    since engine 7 went into the pipeline, is most of them.

    Why it exists.  A finding's id is sha256(plugin|version|file|line|vuln_class|SINK), so the sink
    string is part of the key.  An engine writes what it saw ("direct SQL write"); a human writing
    the confirmation by hand writes what it means ("$wpdb->query (TRUNCATE)").  Same defect, same
    line, two different ids - so record() ADDS a second record instead of upgrading the first, and
    the round is left with a confirmed finding plus an orphan candidate sitting on the same line.
    Closing that orphan is what destroyed a confirmed record on 2026-08-04b: mark_manual_fp()
    matches on target+file+line and took both.  mark_manual_fp() now refuses to demote a Confirmed
    finding, but that is a backstop; the real fix is not to create the duplicate.

    Returns {"action", "id", "merged_from", "siblings"}:
      action      "promoted" (an existing candidate was upgraded) or "recorded" (nothing was there,
                  so this is a finding a human found without any engine row - worth noticing)
      merged_from the engine row's rule_id/verdict, so the round report can say which axis earned it
      siblings    OTHER candidate ids still open at this file:line.  NOT closed automatically: a
                  second row on the same line can be a genuinely different class (a line can be both
                  an unescaped echo and an unprepared query), and auto-closing it would hide a real
                  finding to make the gate green.  Read them and close them deliberately.
    """
    entry = _entry_from(vf, context)
    here = [e for e in load_findings()
            if e.get("target") == vf.plugin and e.get("file") == vf.file
            and int(e.get("line", -1)) == int(vf.line)]
    exact = [e for e in here if e.get("id") == entry["id"]]
    same_class = [e for e in here if e.get("vuln_class") == vf.vuln_class and e not in exact]
    # Prefer the identical fingerprint, then a row of the same class, then any row on this line.
    pool = exact or same_class or here
    prior = next((e for e in pool if str(e.get("status", "")).lower() != "confirmed"), None)
    if prior is None:
        action = record(vf, context)
        return {"action": "recorded", "id": entry["id"], "merged_from": None,
                "siblings": [e["id"] for e in here if e.get("id") != entry["id"]],
                "record_action": action}

    keep_id = prior["id"]
    merged_from = {"rule_id": prior.get("rule_id", ""), "verdict": prior.get("verdict", ""),
                   "engine": prior.get("engines", []), "message": prior.get("message", "")}
    # The engine row's own identity is preserved in history rather than overwritten: "which axis
    # raised this" is the thing we most want to be able to count later.
    merged = dict(prior)
    for k, v in entry.items():
        if k in ("id", "first_seen", "history", "attempts"):
            continue
        merged[k] = v
    merged["id"] = keep_id
    merged["attempts"] = prior.get("attempts", 1) + 1
    merged["updated_at"] = _now()
    merged.setdefault("history", []).append(
        {"at": _now(), "engine": "manual", "verdict": vf.verdict,
         "evidence": "promoted in place from %s (%s)" % (merged_from["rule_id"] or "engine row",
                                                         merged_from["verdict"] or "candidate")})
    merged["promoted_from"] = merged_from
    _write_record(FINDINGS_DIR, keep_id, merged)
    _catalog_source(vf)
    _catalog_sink(vf)
    _catalog_patch(vf)
    return {"action": "promoted", "id": keep_id, "merged_from": merged_from,
            "siblings": [e["id"] for e in here if e.get("id") != keep_id]}


def record_all(vfs: list[VerifiedFinding], context: dict | None = None) -> dict:
    counts = {"added": 0, "updated": 0, "findings": 0, "failed": 0}
    for vf in vfs:
        action = record(vf, context)
        counts[action] += 1
        if STATUS_BY_VERDICT.get(vf.verdict) == "FalsePositive":
            counts["failed"] += 1
        else:
            counts["findings"] += 1
    return counts


# --------------------------------------------------------------------- catalogs
def _catalog_upsert(dirp: Path, key_fields: dict, example: str) -> None:
    key = _catalog_key(key_fields)
    e = _read_record(dirp, key)
    if e is None:
        e = next((x for x in _legacy_entries(dirp)
                  if all(x.get(k) == v for k, v in key_fields.items())), None)
    if e is None:
        e = dict(key_fields)
        e["count"] = 0
        e["examples"] = []
    e["count"] = e.get("count", 0) + 1
    ex = e.setdefault("examples", [])
    if example not in ex and len(ex) < 10:
        ex.append(example)
    _write_record(dirp, key, e)


def _catalog_source(vf: VerifiedFinding) -> None:
    if vf.source:
        _catalog_upsert(SOURCES_DIR, {"value": vf.source},
                        f"{vf.plugin}:{vf.file}:{vf.line}")


def _catalog_sink(vf: VerifiedFinding) -> None:
    _catalog_upsert(SINKS_DIR, {"sink": vf.sink, "vuln_class": vf.vuln_class},
                    f"{vf.plugin}:{vf.file}:{vf.line}")


def _catalog_patch(vf: VerifiedFinding) -> None:
    if vf.verdict == "likely_false_positive":
        return
    _catalog_upsert(PATCHES_DIR, {"vuln_class": vf.vuln_class,
                                  "patch": PATCH_HINT.get(vf.vuln_class, "")},
                    f"{vf.plugin}:{vf.file}:{vf.line}")


# --------------------------------------------------------------------- migration
def migrate_shards() -> dict:
    """One-time: convert legacy monolithic *.json into per-record shard files, then
    rename the legacy file to `*.json.migrated` (gitignored). Idempotent."""
    plans = [
        (FINDINGS_DIR, lambda e: e.get("id")),
        (FAILED_DIR, lambda e: e.get("id")),
        (SOURCES_DIR, lambda e: _catalog_key({"value": e.get("value")})),
        (SINKS_DIR, lambda e: _catalog_key({"sink": e.get("sink"), "vuln_class": e.get("vuln_class")})),
        (PATCHES_DIR, lambda e: _catalog_key({"vuln_class": e.get("vuln_class"), "patch": e.get("patch")})),
        (PAYLOADS_DIR, lambda e: _catalog_key({"vuln_class": e.get("vuln_class"), "payload": e.get("payload")})),
    ]
    counts: dict[str, int] = {}
    for dirp, keyfn in plans:
        legacy = _LEGACY[dirp]
        if not legacy.exists():
            continue
        entries = _legacy_entries(dirp)
        n = 0
        for e in entries:
            key = keyfn(e)
            if not key:
                continue
            if not (dirp / f"{key}.json").exists():
                _write_record(dirp, key, e)
                n += 1
        try:
            legacy.replace(legacy.with_suffix(".json.migrated"))
        except OSError:
            pass
        counts[dirp.name] = n
    return counts

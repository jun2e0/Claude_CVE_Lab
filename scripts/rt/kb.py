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


def _load_all(dirp: Path) -> list[dict]:
    """All records in a shard dir (falls back to the legacy monolith pre-migration)."""
    recs: list[dict] = []
    if dirp.exists():
        for p in sorted(dirp.glob("*.json")):
            r = _read_json(p)
            if r:
                recs.append(r)
    if not recs:
        recs = _legacy_entries(dirp)
    return recs


def _read_record(dirp: Path, key: str) -> dict | None:
    p = dirp / f"{key}.json"
    return _read_json(p) if p.exists() else None


def _write_record(dirp: Path, key: str, record: dict) -> None:
    _atomic_write(dirp / f"{key}.json", record)


def _delete_record(dirp: Path, key: str) -> None:
    try:
        (dirp / f"{key}.json").unlink()
    except OSError:
        pass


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
    WHY (so future scans learn the pattern). Matches by target/file/line."""
    match = None
    for e in load_findings():
        if (e.get("target") == target and e.get("file") == file
                and int(e.get("line", -1)) == int(line)):
            match = e
            break
    if not match:
        return "not_found"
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
def _entry_from(vf: VerifiedFinding, context: dict | None) -> dict:
    context = context or {}
    return {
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
        "verification": vf.verification,
        "dynamic": vf.dynamic,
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

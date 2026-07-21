"""Knowledge base: persist every result (success AND failure), dedup, learn.

Files (under knowledge/):
  findings.json   positive candidates (Confirmed / Candidate)
  failed.json     negatives (FalsePositive) and failed dynamic attempts
  sources.json    catalog of taint sources seen (with counts + examples)
  sinks.json      catalog of sinks seen
  patches.json    class -> patch pattern + examples
  payloads.json   payloads used in dynamic probes
  techniques.json bypass techniques (seeded/curated)

On re-scan the same issue (by fingerprint) is UPDATED in place (attempts++,
updated_at, history) — never duplicated, never deleted. This is the RAG the
scanner consults on the next run to avoid repeating known false positives and
to surface prior cases for the same plugin/author.
"""
from __future__ import annotations

import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import config
from .rules import PATCH_HINT
from .verifier import VerifiedFinding

# Ecosystem-bound results -> platforms/<platform>/knowledge/
FINDINGS = config.KNOWLEDGE_DIR / "findings.json"
FAILED = config.KNOWLEDGE_DIR / "failed.json"
SOURCES = config.KNOWLEDGE_DIR / "sources.json"
SINKS = config.KNOWLEDGE_DIR / "sinks.json"
# Cross-cutting knowledge -> core/knowledge/ (shared across ecosystems)
PATCHES = config.SHARED_KB_DIR / "patches.json"
PAYLOADS = config.SHARED_KB_DIR / "payloads.json"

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


def _load(path: Path) -> dict:
    if path.exists():
        raw = path.read_text(encoding="utf-8")
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            # tolerate a trailing-garbage corruption (e.g. OneDrive sync during a
            # non-atomic write): parse the first complete JSON value and continue.
            obj, _ = json.JSONDecoder().raw_decode(raw)
            return obj
    return {"schema_version": "1.0", "description": "", "entries": []}


def _save(path: Path, data: dict) -> None:
    # atomic write: serialize to a temp file, then rename over the target so a
    # reader (or a sync client like OneDrive) never sees a half-written file.
    blob = json.dumps(data, indent=2, ensure_ascii=False)
    # Defense-in-depth against a sync client racing the write (the workspace lived
    # under OneDrive until 2026-07-17; kept generic in case it is ever synced again):
    # such a client may lock the target (os.replace -> WinError 5 PermissionError) or
    # move/consume the temp itself (WinError 2 FileNotFoundError). Retry the WHOLE write
    # with a fresh, uniquely-named temp each attempt so a sync grab just triggers a
    # clean retry instead of aborting the bulk run.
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


# --------------------------------------------------------------------- learning
def load_findings() -> list[dict]:
    return _load(FINDINGS).get("entries", [])


def load_failed() -> list[dict]:
    return _load(FAILED).get("entries", [])


def known_false_positives() -> set[str]:
    """Fingerprints previously judged FalsePositive — suppress/deprioritize."""
    return {e["id"] for e in load_failed() if e.get("status") == "FalsePositive"}


def prior_for_plugin(slug: str) -> list[dict]:
    return [e for e in load_findings() + load_failed() if e.get("target") == slug]


def candidates_for_plugin(slug: str) -> list[dict]:
    """Positive candidates (findings.json) for a plugin, for dynamic verification."""
    return [e for e in load_findings() if e.get("target") == slug]


def apply_dynamic(entry_id: str, dyn: dict, payload: str = "") -> str:
    """Fold a dynamic (engine 3) result into the stored finding and learn from it.

    confirmed     -> promote to Confirmed in findings.json
    not_confirmed -> annotate (evidence toward FP) but keep; do not fake safety
    unreached     -> annotate inconclusive
    """
    data = _load(FINDINGS)
    for e in data["entries"]:
        if e.get("id") == entry_id:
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
                {"at": _now(), "engine": "dynamic", "verdict": dv,
                 "evidence": dyn.get("evidence", "")})
            _save(FINDINGS, data)
            if payload:
                record_payload(e.get("vuln_class", ""), payload, dv,
                               f"{e.get('target')}:{e.get('file')}:{e.get('line')}")
            return dv
    return "not_found"


def mark_manual_fp(target: str, file: str, line: int, reason: str) -> str:
    """Move a manually-reviewed false positive from findings.json to failed.json,
    recording WHY (so future scans learn the pattern). Matches by target/file/line.
    """
    data = _load(FINDINGS)
    moved = None
    keep = []
    for e in data["entries"]:
        if (e.get("target") == target and e.get("file") == file
                and int(e.get("line", -1)) == int(line)):
            moved = e
        else:
            keep.append(e)
    if not moved:
        return "not_found"
    data["entries"] = keep
    _save(FINDINGS, data)

    moved["status"] = "FalsePositive"
    moved["verdict"] = "manual_false_positive"
    moved["confidence"] = "high"
    moved["manual_review"] = reason
    moved["updated_at"] = _now()
    moved.setdefault("history", []).append(
        {"at": _now(), "engine": "manual", "verdict": "false_positive", "evidence": reason})
    fdata = _load(FAILED)
    # dedup: if this id already exists in failed.json, update in place
    for i, e in enumerate(fdata["entries"]):
        if e.get("id") == moved["id"]:
            fdata["entries"][i] = moved
            _save(FAILED, fdata)
            return "moved"
    fdata["entries"].append(moved)
    _save(FAILED, fdata)
    return "moved"


def record_payload(vuln_class: str, payload: str, outcome: str, example: str) -> None:
    data = _load(PAYLOADS)
    for e in data["entries"]:
        if e.get("vuln_class") == vuln_class and e.get("payload") == payload:
            e["uses"] = e.get("uses", 0) + 1
            e.setdefault("outcomes", {})
            e["outcomes"][outcome] = e["outcomes"].get(outcome, 0) + 1
            ex = e.setdefault("examples", [])
            if example not in ex and len(ex) < 10:
                ex.append(example)
            _save(PAYLOADS, data)
            return
    data["entries"].append({
        "vuln_class": vuln_class, "payload": payload, "uses": 1,
        "outcomes": {outcome: 1}, "examples": [example],
    })
    _save(PAYLOADS, data)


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


def _upsert(path: Path, entry: dict) -> str:
    data = _load(path)
    entries = data["entries"]
    for e in entries:
        if e.get("id") == entry["id"]:
            e["attempts"] = e.get("attempts", 1) + 1
            e["updated_at"] = _now()
            e.setdefault("history", []).append(
                {"at": _now(), "verdict": entry["verdict"], "confidence": entry["confidence"]}
            )
            # A dynamically/manually CONFIRMED finding is authoritative: a later
            # static re-scan must not downgrade it back to a candidate.
            locked = e.get("status") == "Confirmed" or e.get("dynamic_verdict") == "confirmed"
            refresh = ("rationale", "verification", "engines", "agreement", "code", "diff")
            if not locked:
                refresh = ("status", "verdict", "confidence") + refresh
            for k in refresh:
                e[k] = entry[k]
            _save(path, data)
            return "updated"
    entries.append(entry)
    _save(path, data)
    return "added"


def record(vf: VerifiedFinding, context: dict | None = None) -> str:
    """Route a verified finding to findings.json or failed.json and update catalogs."""
    entry = _entry_from(vf, context)
    target = FAILED if entry["status"] == "FalsePositive" else FINDINGS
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
def _catalog_upsert(path: Path, key_fields: dict, example: str) -> None:
    data = _load(path)
    for e in data["entries"]:
        if all(e.get(k) == v for k, v in key_fields.items()):
            e["count"] = e.get("count", 0) + 1
            ex = e.setdefault("examples", [])
            if example not in ex and len(ex) < 10:
                ex.append(example)
            _save(path, data)
            return
    entry = dict(key_fields)
    entry["count"] = 1
    entry["examples"] = [example]
    data["entries"].append(entry)
    _save(path, data)


def _catalog_source(vf: VerifiedFinding) -> None:
    if vf.source:
        _catalog_upsert(SOURCES, {"value": vf.source},
                        f"{vf.plugin}:{vf.file}:{vf.line}")


def _catalog_sink(vf: VerifiedFinding) -> None:
    _catalog_upsert(SINKS, {"sink": vf.sink, "vuln_class": vf.vuln_class},
                    f"{vf.plugin}:{vf.file}:{vf.line}")


def _catalog_patch(vf: VerifiedFinding) -> None:
    if vf.verdict == "likely_false_positive":
        return
    _catalog_upsert(PATCHES, {"vuln_class": vf.vuln_class,
                              "patch": PATCH_HINT.get(vf.vuln_class, "")},
                    f"{vf.plugin}:{vf.file}:{vf.line}")

#!/usr/bin/env python3
"""
CVE Level-B recorder: fold a code-analyzed known CVE into the KB as BOTH
  (1) an instance -> platforms/<platform>/knowledge/findings/<id>.json
      (tagged status=Confirmed, verdict=known_cve, source=cve-import, cve=<id>)
  (2) a reusable pattern -> core/knowledge/techniques.json (deduped by name)

The code analysis (locating file:line/sink/mechanism, verifying the affected version
actually contains the vulnerable code) is done by Claude; this tool just records the
result consistently so the collaborator's KB matches.

Usage:
  python scripts/cve_learn.py <payload.json>
payload.json = {instance: {...}, technique: {...}}  (technique optional)
"""
import hashlib, json, sys, time
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.path.insert(0, str(Path(__file__).resolve().parent))
from rt import config  # noqa: E402  (resolves platform-aware paths)

FINDINGS = config.KNOWLEDGE_DIR / "findings"
TECHS = config.SHARED_KB_DIR / "techniques.json"


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def record_instance(i):
    fid = hashlib.sha256(f"cve:{i['cve']}:{i['target']}:{i['file']}:{i['line']}".encode()).hexdigest()[:16]
    entry = {
        "id": fid,
        "source": "cve-import",
        "cve": i["cve"],
        "cwe": i.get("cwe", ""),
        "target": i["target"],
        "version": i.get("version", ""),
        "vuln_class": i["vuln_class"],
        "file": i["file"],
        "line": i.get("line", 0),
        "sink": i.get("sink", ""),
        "source_input": i.get("source", ""),
        "guards": i.get("guards", []),
        "severity_hint": i.get("severity", ""),
        "status": "Confirmed",
        "verdict": "known_cve",
        "confidence": "high",
        "engines": ["cve-import"],
        "finding": i["vuln_class"],
        "rationale": i.get("rationale", ""),
        "code": i.get("code", ""),
        "refs": i.get("refs", []),
        "first_seen": _now(),
        "updated_at": _now(),
        "history": [{"at": _now(), "engine": "cve-import", "verdict": "known_cve",
                     "evidence": i.get("rationale", "")[:300]}],
    }
    FINDINGS.mkdir(parents=True, exist_ok=True)
    (FINDINGS / f"{fid}.json").write_text(json.dumps(entry, ensure_ascii=False, indent=2), encoding="utf-8")
    return fid


def add_technique(t):
    doc = json.loads(TECHS.read_text(encoding="utf-8")) if TECHS.exists() else {
        "schema_version": "1.0", "description": "Reusable attack/bypass techniques by vulnerability class.", "entries": []}
    names = {e.get("name") for e in doc["entries"]}
    if t["name"] in names:  # update existing
        doc["entries"] = [t if e.get("name") == t["name"] else e for e in doc["entries"]]
        action = "updated"
    else:
        doc["entries"].append(t)
        action = "added"
    TECHS.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    return action


def main():
    payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    fid = record_instance(payload["instance"])
    print(f"instance shard: findings/{fid}.json  ({payload['instance']['cve']})")
    if payload.get("technique"):
        act = add_technique(payload["technique"])
        print(f"technique {act}: {payload['technique']['name']}")


if __name__ == "__main__":
    main()

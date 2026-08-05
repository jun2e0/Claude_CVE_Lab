#!/usr/bin/env python
"""Regression for the sharded KB backend (kb.py) — one JSON file per record.

Uses a throwaway temp dir (kb's dir globals are repointed) so the real KB under
platforms/wordpress/knowledge/ is never touched. Checks:
  - record() writes a per-fingerprint shard file
  - re-record() upserts in place (attempts++), never duplicates
  - mark_manual_fp() moves the shard from findings/ to failed/
  - known_false_positives() reflects the move
  - catalogs (sinks) are sharded too
"""
import shutil
import sys
import tempfile
from pathlib import Path

try:
    # cp949 consoles choke on the em-dash / arrows these tests print (see CLAUDE.md).
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

WS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(WS / "scripts"))
from rt import kb  # noqa: E402
from rt.verifier import VerifiedFinding  # noqa: E402


def mk(**over):
    base = dict(plugin="testplug", version="1.0", file="inc/x.php", line=10,
               vuln_class="sqli", sink="wpdb_query", code="$wpdb->query($_GET[q])",
               engines=["custom"], agreement=False, guards=[], verdict="needs_review",
               confidence="medium", rationale="r", severity_hint="ERROR", diff="- x")
    base.update(over)
    return VerifiedFinding(**base)


def main():
    fails = 0

    def check(name, cond):
        nonlocal fails
        print(f"  [{'PASS' if cond else '*** FAIL ***'}] {name}")
        fails += not cond

    tmp = Path(tempfile.mkdtemp(prefix="rt_kb_test_"))
    try:
        kb.FINDINGS_DIR = tmp / "findings"
        kb.FAILED_DIR = tmp / "failed"
        kb.SINKS_DIR = tmp / "sinks"
        kb.SOURCES_DIR = tmp / "sources"
        kb.PATCHES_DIR = tmp / "patches"
        kb.PAYLOADS_DIR = tmp / "payloads"

        vf = mk()
        fid = vf.fingerprint()
        action = kb.record(vf)
        check("record() -> 'added'", action == "added")
        check("per-fingerprint shard file created", (kb.FINDINGS_DIR / f"{fid}.json").exists())
        check("load_findings() returns it", any(e["id"] == fid for e in kb.load_findings()))
        check("sink catalog sharded", any(kb.SINKS_DIR.glob("*.json")))

        # re-record same finding -> upsert (no duplicate, attempts++)
        act2 = kb.record(mk())
        check("re-record() -> 'updated'", act2 == "updated")
        check("no duplicate (1 findings file)", len(list(kb.FINDINGS_DIR.glob("*.json"))) == 1)
        check("attempts incremented to 2", kb._read_record(kb.FINDINGS_DIR, fid)["attempts"] == 2)

        # a DIFFERENT finding -> its own file (this is the whole point: no shared file)
        kb.record(mk(line=20))
        check("distinct finding -> separate file", len(list(kb.FINDINGS_DIR.glob("*.json"))) == 2)

        # manual FP moves the shard findings/ -> failed/
        moved = kb.mark_manual_fp("testplug", "inc/x.php", 10, "sanitized upstream")
        check("mark_manual_fp() -> 'moved'", moved == "moved")
        check("removed from findings/", not (kb.FINDINGS_DIR / f"{fid}.json").exists())
        check("written to failed/", (kb.FAILED_DIR / f"{fid}.json").exists())
        check("known_false_positives() includes it", fid in kb.known_false_positives())
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\n{'ALL PASS' if not fails else str(fails)+' FAILED'}")
    return 1 if fails else 0



def test_manual_fp_never_demotes_a_confirmed_finding():
    """target+file+line is not a unique key, and a Confirmed record must survive a closer script.

    Real loss, 2026-08-04: engine 7 raised its own row at the same file:line as a finding that was
    later confirmed, so closing the axis row moved BOTH to failed/ - taking six verification
    entries, an escalation pass and a CVE verdict with it. The round gate then printed
    GATE: PASS with 0 confirmed, i.e. a green light over a deleted finding.
    """
    import tempfile, json, os
    from pathlib import Path as _P
    from rt import kb as _kb

    tmp = _P(tempfile.mkdtemp(prefix="kbfp_"))
    old_f, old_x = _kb.FINDINGS_DIR, _kb.FAILED_DIR
    _kb.FINDINGS_DIR, _kb.FAILED_DIR = tmp / "findings", tmp / "failed"
    _kb.FINDINGS_DIR.mkdir(parents=True); _kb.FAILED_DIR.mkdir(parents=True)
    try:
        common = {"target": "p", "file": "a.php", "line": 10, "vuln_class": "x"}
        (_kb.FINDINGS_DIR / "conf1.json").write_text(json.dumps(
            dict(common, id="conf1", status="Confirmed", verdict="confirmed")), encoding="utf-8")
        (_kb.FINDINGS_DIR / "axis1.json").write_text(json.dumps(
            dict(common, id="axis1", status="Candidate", verdict="axis_review")), encoding="utf-8")

        r = _kb.mark_manual_fp("p", "a.php", 10, "closing the axis row")
        ok_moved = r == "moved"
        ok_conf_alive = (_kb.FINDINGS_DIR / "conf1.json").exists()
        ok_axis_closed = (_kb.FAILED_DIR / "axis1.json").exists()

        # with only the confirmed left, it must refuse rather than move it
        r2 = _kb.mark_manual_fp("p", "a.php", 10, "second attempt")
        ok_refused = r2 == "refused_confirmed" and (_kb.FINDINGS_DIR / "conf1.json").exists()

        print("  [%s] the sibling axis row is closed" % ("ok" if ok_moved and ok_axis_closed else "FAIL"))
        print("  [%s] the Confirmed record SURVIVES" % ("ok" if ok_conf_alive else "FAIL"))
        print("  [%s] a second call refuses instead of demoting it (got %r)"
              % ("ok" if ok_refused else "FAIL", r2))
        return ok_moved and ok_conf_alive and ok_axis_closed and ok_refused
    finally:
        _kb.FINDINGS_DIR, _kb.FAILED_DIR = old_f, old_x


def test_promote_upgrades_the_engine_row_in_place():
    """The other half of the 2026-08-04b accident: don't create the duplicate in the first place.

    An engine row and a hand-written confirmation of the SAME defect get different ids, because
    the fingerprint includes the sink string and the engine writes what it saw ("direct SQL write")
    while a human writes what it means ("$wpdb->query (TRUNCATE)"). record() therefore ADDS a second
    record; promote() upgrades the existing one.
    """
    import tempfile, json
    from pathlib import Path as _P
    from rt import kb as _kb
    from rt.verifier import VerifiedFinding as _VF

    tmp = _P(tempfile.mkdtemp(prefix="kbpromo_"))
    saved = (_kb.FINDINGS_DIR, _kb.FAILED_DIR, _kb.SINKS_DIR, _kb.SOURCES_DIR,
             _kb.PATCHES_DIR, _kb.PAYLOADS_DIR)
    _kb.FINDINGS_DIR, _kb.FAILED_DIR = tmp / "findings", tmp / "failed"
    _kb.SINKS_DIR, _kb.SOURCES_DIR = tmp / "sinks", tmp / "sources"
    _kb.PATCHES_DIR, _kb.PAYLOADS_DIR = tmp / "patches", tmp / "payloads"
    for d in (_kb.FINDINGS_DIR, _kb.FAILED_DIR, _kb.SINKS_DIR, _kb.SOURCES_DIR,
              _kb.PATCHES_DIR, _kb.PAYLOADS_DIR):
        d.mkdir(parents=True, exist_ok=True)
    _kb.invalidate_cache()
    try:
        (_kb.FINDINGS_DIR / "axisrow.json").write_text(json.dumps({
            "id": "axisrow", "target": "p", "file": "a.php", "line": 167,
            "vuln_class": "broken_access_control", "sink": "direct SQL write",
            "status": "Candidate", "verdict": "axis_review", "rule_id": "axes/nonce",
            "attempts": 1, "history": [], "first_seen": "2026-01-01T00:00:00",
        }), encoding="utf-8")
        _kb.invalidate_cache()

        vf = _VF(plugin="p", version="1.0", file="a.php", line=167,
                 vuln_class="broken_access_control", sink="$wpdb->query (TRUNCATE)",
                 code="...", engines=["engine7", "engine3"], agreement=2,
                 guards=["nonce:NONE"], verdict="confirmed", confidence=0.95,
                 rationale="confirmed by hand", severity_hint="medium", diff="")
        res = _kb.promote(vf)
        _kb.invalidate_cache()
        files = sorted(p.name for p in _kb.FINDINGS_DIR.glob("*.json"))

        ok_one = files == ["axisrow.json"]
        rec = _kb._read_record(_kb.FINDINGS_DIR, "axisrow") or {}
        ok_conf = rec.get("status") == "Confirmed" and rec.get("verdict") == "confirmed"
        ok_prov = (rec.get("promoted_from") or {}).get("rule_id") == "axes/nonce"
        ok_first = rec.get("first_seen") == "2026-01-01T00:00:00"
        ok_action = res.get("action") == "promoted" and res.get("id") == "axisrow"

        # NEGATIVE control: with no engine row present, promote() must still record the finding
        # rather than silently dropping it - a human-found bug is not less real.
        vf2 = _VF(plugin="p", version="1.0", file="b.php", line=9,
                  vuln_class="sql_injection", sink="$wpdb->get_results", code="...",
                  engines=["engine1"], agreement=1, guards=[], verdict="confirmed",
                  confidence=0.9, rationale="found by reading", severity_hint="high", diff="")
        res2 = _kb.promote(vf2)
        _kb.invalidate_cache()
        ok_fallback = (res2.get("action") == "recorded"
                       and (_kb.FINDINGS_DIR / f"{res2['id']}.json").exists())

        print("  [%s] exactly ONE record survives (no duplicate)" % ("ok" if ok_one else "FAIL"))
        print("  [%s] the engine row is now Confirmed" % ("ok" if ok_conf else "FAIL"))
        print("  [%s] which axis raised it is preserved" % ("ok" if ok_prov else "FAIL"))
        print("  [%s] original first_seen kept" % ("ok" if ok_first else "FAIL"))
        print("  [%s] returns action=promoted with the kept id" % ("ok" if ok_action else "FAIL"))
        print("  [%s] NEGATIVE: no engine row -> still recorded" % ("ok" if ok_fallback else "FAIL"))
        return all([ok_one, ok_conf, ok_prov, ok_first, ok_action, ok_fallback])
    finally:
        (_kb.FINDINGS_DIR, _kb.FAILED_DIR, _kb.SINKS_DIR, _kb.SOURCES_DIR,
         _kb.PATCHES_DIR, _kb.PAYLOADS_DIR) = saved
        _kb.invalidate_cache()


def test_a_redirected_kb_dir_cannot_clobber_the_real_disk_cache() -> bool:
    """A temp KB must not write its consolidated cache over the real one.

    This is not hypothetical: on 2026-08-05 a test run left
    .cache/kb/wordpress_failed.json holding ONE record instead of 24,230, because
    the cache filename was keyed on the dir's basename ("failed") while
    config.WORKSPACE stayed pointed at the real tree.  Nothing failed and nothing
    was logged - the only symptom was that the next round spent >13 minutes
    re-reading 24k shards before printing its first line.  Silent, and it would
    have recurred after every test run.
    """
    import tempfile, json
    from pathlib import Path as _P
    from rt import kb as _kb, config as _cfg

    real = _kb._disk_cache_path(_kb.FAILED_DIR)
    before = real.read_bytes() if real.exists() else None

    tmp = _P(tempfile.mkdtemp(prefix="kbcache_"))
    saved = (_kb.FINDINGS_DIR, _kb.FAILED_DIR)
    _kb.FINDINGS_DIR, _kb.FAILED_DIR = tmp / "findings", tmp / "failed"
    _kb.FINDINGS_DIR.mkdir(parents=True); _kb.FAILED_DIR.mkdir(parents=True)
    _kb.invalidate_cache()
    try:
        (_kb.FAILED_DIR / "only.json").write_text(
            json.dumps({"id": "only", "target": "p"}), encoding="utf-8")
        _kb.load_failed()          # populates + persists the consolidated cache

        redirected = _kb._disk_cache_path(_kb.FAILED_DIR)
        ok_elsewhere = redirected != real
        ok_inside = tmp in redirected.parents          # dies with the temp tree
        after = real.read_bytes() if real.exists() else None
        ok_untouched = after == before

        print("  [%s] redirected dir gets its OWN cache path" % ("ok" if ok_elsewhere else "FAIL"))
        print("  [%s] that cache lives inside the temp tree" % ("ok" if ok_inside else "FAIL"))
        print("  [%s] the real cache is byte-identical afterwards"
              % ("ok" if ok_untouched else "FAIL"))
        if not ok_untouched:
            n = len(json.loads(after or b'{}').get("records") or {}) if after else 0
            print("       real cache now holds %d records" % n)
        return all([ok_elsewhere, ok_inside, ok_untouched])
    finally:
        (_kb.FINDINGS_DIR, _kb.FAILED_DIR) = saved
        _kb.invalidate_cache()


print()
print("case: mark_manual_fp must never demote a Confirmed finding")
_ok = test_manual_fp_never_demotes_a_confirmed_finding()
print("  ->", "PASS" if _ok else "FAIL")
if not _ok:
    raise SystemExit(1)

print()
print("case: promote() upgrades the engine row instead of duplicating it")
_ok2 = test_promote_upgrades_the_engine_row_in_place()
print("  ->", "PASS" if _ok2 else "FAIL")
if not _ok2:
    raise SystemExit(1)

print()
print("case: a redirected KB dir must not clobber the real consolidated cache")
_ok3 = test_a_redirected_kb_dir_cannot_clobber_the_real_disk_cache()
print("  ->", "PASS" if _ok3 else "FAIL")
if not _ok3:
    raise SystemExit(1)

if __name__ == "__main__":
    raise SystemExit(main())

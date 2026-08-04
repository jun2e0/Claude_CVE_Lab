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


print()
print("case: mark_manual_fp must never demote a Confirmed finding")
_ok = test_manual_fp_never_demotes_a_confirmed_finding()
print("  ->", "PASS" if _ok else "FAIL")
if not _ok:
    raise SystemExit(1)

if __name__ == "__main__":
    raise SystemExit(main())

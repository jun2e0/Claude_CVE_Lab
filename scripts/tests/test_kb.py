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


if __name__ == "__main__":
    raise SystemExit(main())

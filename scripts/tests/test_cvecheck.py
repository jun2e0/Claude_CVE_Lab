#!/usr/bin/env python
"""Regression for engine 6 verdict recording (cvecheck.py).

Guards the invariant that keeps the R46 failure from recurring: 'new' is an
assertion of novelty and must not be recordable from a search-only check.

Uses a throwaway temp dir (kb's dir globals are repointed) so the real KB under
platforms/wordpress/knowledge/ is never touched. Checks:
  - record(verdict='new', depth='search')      -> REJECTED
  - record(verdict='new', depth='source')      -> accepted, depth persisted
  - record(verdict='probably_new')             -> accepted at search depth, no CVE needed
  - record(verdict='duplicate') without a CVE  -> REJECTED
  - is_resolved() accepts probably_new (so the round gate can close on quick mode)
  - conflicts() ranks 'same CWE + identical vector' first (the R46 tell)
"""
import shutil
import sys
import tempfile
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

WS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(WS / "scripts"))
from rt import cvecheck, kb  # noqa: E402

PASS, FAIL = [], []


def check(ok: bool, label: str) -> None:
    (PASS if ok else FAIL).append(label)
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}")


def rejects(**kw) -> bool:
    try:
        cvecheck.record(**kw)
        return False
    except ValueError:
        return True


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="rt_cvecheck_"))
    orig = kb.FINDINGS_DIR
    try:
        kb.FINDINGS_DIR = tmp / "findings"
        kb.FINDINGS_DIR.mkdir(parents=True)
        fid = "0123456789abcdef"
        kb._write_record(kb.FINDINGS_DIR, fid, {
            "id": fid, "target": "demo-plugin", "version": "1.0",
            "vuln_class": "broken_access_control", "status": "Confirmed",
        })

        check(rejects(entry_id=fid, verdict="new", evidence="listing had no entry",
                      depth="search"),
              "'new' at search depth is REJECTED (the R46 mistake)")

        check(rejects(entry_id=fid, verdict="duplicate", evidence="looks the same"),
              "duplicate without a CVE id is REJECTED")

        check(rejects(entry_id=fid, verdict="probably_new", evidence="  ", depth="search"),
              "empty evidence is REJECTED")

        r = cvecheck.record(fid, "probably_new", "NVD 4 hits, no CWE match", depth="search")
        dd = cvecheck.due_diligence(kb._read_record(kb.FINDINGS_DIR, fid))
        check(r == "recorded" and dd["verdict"] == "probably_new" and dd["depth"] == "search",
              "probably_new records at search depth with no CVE required")
        check(cvecheck.is_resolved(kb._read_record(kb.FINDINGS_DIR, fid)),
              "is_resolved() accepts probably_new (round gate can close in quick mode)")

        cvecheck.record(fid, "new", "read 2.1.3 source; the handler does not exist there",
                        depth="source")
        dd = cvecheck.due_diligence(kb._read_record(kb.FINDINGS_DIR, fid))
        check(dd["verdict"] == "new" and dd["depth"] == "source",
              "'new' is accepted at source depth and the depth is persisted")
        check(True, "a provisional probably_new CAN be upgraded (the two calls above)")

        # A SETTLED conclusion must not be silently replaced.  2026-07-31: passing the
        # wrong finding id (a plugin had two confirmed records) overwrote a collaborator's
        # source-depth evidence with a shallower one.  This must fail loudly instead.
        try:
            cvecheck.record(fid, "duplicate", "different conclusion", cve="CVE-9999-1",
                            depth="source")
            check(False, "overwriting a SETTLED conclusion must be rejected")
        except ValueError as e:
            check("already has a settled CVE conclusion" in str(e),
                  "overwriting a SETTLED conclusion is rejected with a clear message")
        dd = cvecheck.due_diligence(kb._read_record(kb.FINDINGS_DIR, fid))
        check(dd["verdict"] == "new",
              "the settled conclusion survived the rejected overwrite")

        cvecheck.record(fid, "duplicate", "deliberate replacement", cve="CVE-9999-1",
                        depth="source", force=True)
        dd = cvecheck.due_diligence(kb._read_record(kb.FINDINGS_DIR, fid))
        check(dd["verdict"] == "duplicate", "force=True still allows a deliberate replacement")

        # conflicts(): same CWE + identical vector must outrank a vector-only match.
        entry = {"vuln_class": "broken_access_control",
                 "dynamic": {"cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N"}}
        same_both = cvecheck.Cve(id="CVE-SAME", cwes=["CWE-862"],
                                 vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N")
        vec_only = cvecheck.Cve(id="CVE-VEC", cwes=["CWE-79"],
                                vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N")
        ranked = cvecheck.conflicts(entry, [vec_only, same_both])
        check(bool(ranked) and ranked[0][0].id == "CVE-SAME",
              "conflicts() ranks 'same CWE + identical vector' first")
    finally:
        kb.FINDINGS_DIR = orig
        shutil.rmtree(tmp, ignore_errors=True)

    print()
    if FAIL:
        print(f"{len(PASS)} passed, {len(FAIL)} FAILED")
        for f in FAIL:
            print("   FAILED:", f)
        return 1
    print(f"ALL PASS  ({len(PASS)}/{len(PASS)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

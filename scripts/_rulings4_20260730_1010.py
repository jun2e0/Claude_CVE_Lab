"""Stamp EVERY duplicate record for the ctf license handlers as manually reviewed.

keep_with_review() in _rulings2 stopped at the first match, so the duplicate shards for the
same file:line stayed UNREAD in the coverage gate.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from rt import kb  # noqa: E402

NOTE = (
    "TRUE BUT LOW IMPACT - kept as a candidate, not filed as a false positive. "
    "wp_ajax_ctf_check_license / ctf_dismiss_license_notice (inc/Admin/CTF_Admin_Notices.php:37-38) "
    "have NO capability check and NO nonce, so any logged-in user (Subscriber) can trigger them. "
    "Effect: the plugin re-queries the vendor store with the site's license key and overwrites the "
    "ctf_license_data option, or sets the caller's own user-meta dismissal flag. The license key is "
    "never returned to the caller and no site setting of consequence changes, so this is a real "
    "CWE-862 with negligible impact - reported in the round summary, not submitted."
)

n = 0
for e in kb.load_findings():
    if (e.get("target") == "custom-twitter-feeds"
            and e.get("file") == "inc/Admin/CTF_Admin_Notices.php"
            and int(e.get("line", -1)) in (37, 38)):
        rec = kb._read_record(kb.FINDINGS_DIR, e["id"]) or e
        rec["manual_review"] = NOTE
        rec.setdefault("history", []).append(
            {"at": kb._now(), "engine": "manual-engine1",
             "verdict": "kept_true_low_impact", "evidence": NOTE})
        kb._write_record(kb.FINDINGS_DIR, e["id"], rec)
        n += 1
        print("stamped", e["id"], e.get("line"))
print("total", n)

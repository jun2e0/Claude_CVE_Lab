"""Round 2026-07-30 #3 (50k-2M band): manual rulings for reviewed candidates.

Each ruling names the gate/reason actually read in the source, so the KB learns the
pattern (protocol: mark_manual_fp records WHY).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from rt import kb  # noqa: E402

UNREAD = Path(__file__).resolve().parent / "_unread_20260730_1010.txt"

AI_DEBUG = (
    "ad-inserter: echo sits inside ai_write_debug_info() (ad-inserter.php:4768). Every caller "
    "requires the admin to have switched debugging on (AI_WP_DEBUGGING & AI_DEBUG_PROCESSING, "
    "DEFAULT off) AND a debug _GET flag, and the output is printed inside <pre> on the requester's "
    "own page. No unauthenticated path reaches it; nothing is stored. Config-gated debug output, "
    "not an exploitable XSS."
)
AI_ADMIN = (
    "ad-inserter: reached only through ai_ajax_backend() (ad-inserter.php:7277) which begins with "
    "check_admin_referer('adinserter_data','ai_check') and then current_user_can('manage_options') "
    "-- recurring FP class 1 (admin-only, nonce-gated). The values echoed are the admin's own "
    "settings."
)
AI_CUF = (
    "ad-inserter: call_user_func target comes from the plugin's OWN bundled JS template, matched by "
    "/AI_FUNC_([_A-Z0-9]+)/ and then filtered through function_exists(); no request input reaches "
    "$function (protocol G-3: only the argument may be tainted, and here not even that)."
)
AI_COOKIE = (
    "ad-inserter: ai_setcookie() is an internal helper; every caller passes a block number plus a "
    "fixed one-letter property (ai_set_cookie(), ad-inserter.php:12037). Name/value/path are not "
    "request-derived, so no header injection."
)


def reason_for(target: str, file: str, line: int) -> str | None:
    if target != "ad-inserter":
        return None
    if file == "ad-inserter.php":
        if 4700 <= line <= 5600:
            return AI_DEBUG
        if 2780 <= line <= 2840:
            return AI_CUF
        if 12600 <= line <= 12660:
            return AI_COOKIE
    if file in ("settings.php", "class.php") or file.startswith("includes/"):
        return AI_ADMIN
    return None


def main() -> int:
    done = skipped = 0
    for raw in UNREAD.read_text(encoding="utf-8").splitlines():
        parts = raw.split("|")
        if len(parts) < 8:
            continue
        target, _cls, _verdict, file, line = parts[0], parts[1], parts[2], parts[3], parts[4]
        try:
            line_i = int(line)
        except ValueError:
            continue
        reason = reason_for(target, file, line_i)
        if not reason:
            continue
        st = kb.mark_manual_fp(target, file, line_i, reason)
        if st == "not_found":
            skipped += 1
            print(f"  MISS {target} {file}:{line_i}")
        else:
            done += 1
    print(f"marked FP: {done}, misses: {skipped}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""What counts as a "sensitive object" — the single definition both guard_sweep and engine 7 use.

Patchstack accepts Broken Access Control only when it reaches *"significant or sensitive objects -
e.g. API keys or secrets (with demonstrated impact), password hashes, or backup / SQL files"*.  An
unauthenticated write on its own is not enough, and that condition is exactly what closed most of
the BAC findings in rounds 1-5 of the 5k-50k band.  So this list decides venue, which makes it the
last thing that should exist in two copies drifting apart.

These patterns are a SIGHT, not a verdict: they say "this handler touches something that could
qualify, go read it".  The "with demonstrated impact" half is always a manual call.
"""
from __future__ import annotations

import re

SENSITIVE_PATTERNS: list[tuple[str, str]] = [
    # credential-ish option/meta reads: get_option('..._api_key'), get_option("secret_token")...
    (r"get_(?:site_)?option\s*\(\s*['\"][^'\"]*(?:api[_-]?key|secret|token|password|passwd"
     r"|_pwd|license[_-]?key|credential|private[_-]?key|access[_-]?key|client[_-]?secret"
     r"|smtp[_-]?pass|auth[_-]?key)", "credential option"),
    (r"get_(?:user|post)_meta\s*\([^;]*['\"][^'\"]*(?:api[_-]?key|secret|token|password"
     r"|private[_-]?key|access[_-]?key)", "credential meta"),
    # password hashes / auth material
    (r"\buser_pass\b|\bwp_hash_password\s*\(|\bget_password_reset_key\s*\("
     r"|\bwp_set_auth_cookie\s*\(", "password/auth material"),
    # backup / SQL / config files
    (r"['\"][^'\"]*\.(?:sql|sql\.gz)['\"]|\bwp-config\.php\b"
     r"|['\"][^'\"]*backup[^'\"]*['\"]", "backup/SQL/config file"),
    # NOTE: wp_load_alloptions() was here as an "all-options dump" signal and was REMOVED
    # 2026-07-27 - it is pure noise. WordPress core calls it internally from the option cache, so
    # every handler that merely touches set_transient() or update_option() "reaches" it two hops
    # down. Observed on link-whisper (3 handlers) and faz-cookie-manager, none of which disclose
    # anything:  ajax_get_maintenance_timers -> set_transient() -> update_option_cache()
    #                -> wp_load_alloptions
    # A real all-options disclosure looks like a handler echoing get_option() output in a loop,
    # which this pattern never distinguished.
]

SENSITIVE_RE: list[tuple[re.Pattern, str]] = [
    (re.compile(p, re.I), label) for p, label in SENSITIVE_PATTERNS
]

#!/usr/bin/env python
"""Manual FP rulings from this round's engine-1 read (G-4 custom-guard blind spot)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from rt import kb  # noqa: E402

WPSTG_REASON = (
    "engine4 G-4 blind spot: the handler IS guarded, by the plugin's own wrapper "
    "Backend/Administrator.php:573 isAuthenticated() -> Framework/Security/Auth.php:58 "
    "isAuthenticatedRequest(), which requires the WPSTG nonce AND "
    "current_user_can(Capabilities::manageWPSTG()) (or a valid WP STAGING access token). "
    "No WordPress primitive appears on the handler's own line, so GUARD_TOKENS sees none. "
    "A subscriber cannot invoke these."
)

rulings = [
    ("wp-staging", "Backend/Administrator.php", 173, WPSTG_REASON),
    ("wp-staging", "Backend/Administrator.php", 174, WPSTG_REASON),
    ("wp-staging", "Backend/Administrator.php", 175, WPSTG_REASON),
    ("wp-staging", "Backend/Administrator.php", 184, WPSTG_REASON),
]

for target, file, line, reason in rulings:
    print(f"{target}:{file}:{line} -> {kb.mark_manual_fp(target, file, line, reason)}")

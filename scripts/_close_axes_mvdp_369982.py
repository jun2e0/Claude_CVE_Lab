#!/usr/bin/env python3
"""Close the 11 engine7 axis_review UNREAD candidates for the 2026-08-28b mVDP round
after subagent source review. seed 369982. All FALSE-LEAD."""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
from rt import kb

FPS = [
 # ---- peppol-plugged: only unauth-reachable is guest checkout -> hardcoded vendor URL; notices ajax gated ----
 ("peppol-plugged","inc/admin/admin-notices.php",8,
  "BAC axis FP: admin-notices bootstrap; dismiss handlers require nonce + manage_options (verified). No low-priv/unauth reach."),
 ("peppol-plugged","inc/admin/admin-notices.php",9,
  "BAC axis FP: same admin-notices class init; state change gated by nonce + manage_options."),
 ("peppol-plugged","inc/admin/admin-notices.php",100,
  "BAC axis FP: notice-dismiss ajax has check_ajax_referer + current_user_can('manage_options'); only writes a dismissed-notice option."),
 ("peppol-plugged","inc/admin/admin-notices.php",119,
  "BAC axis FP: same dismiss ajax handler, capability+nonce enforced; no sensitive sink."),
 # ---- wps-team: shared ajax router enforces nonce+cap; nopriv path is unregistered dead code ----
 ("wps-team","includes/admin/api.php",56,
  "options_write axis FP: shortcode CRUD route runs through ajax-handler router (check_ajax_referer + edit_posts); writes JSON shortcode settings through Shortcode_Editor sanitization, not an arbitrary option."),
 ("wps-team","includes/admin/api.php",121,
  "options_write axis FP: same router-gated shortcode CRUD (nonce + edit_posts); temp_save_settings writes sanitized shortcode config only."),
 ("wps-team","includes/managers/export-import-manager.php",946,
  "file_upload axis FP: save_imported_file is manage_options-only, enforces .zip extension + sanitize_file_name; JSON payload json_decode'd, not unserialized."),
 ("wps-team","includes/managers/export-import-manager.php",978,
  "path_traversal axis FP: this IS the zip-slip guard (lines ~987-1012 reject ../, ..\\, absolute paths and validate each entry's normalized target is prefixed by the base dir); route is manage_options-only. The scanner flagged the guard itself."),
 # ---- sigmize: unauth cookie path json_decode+HMAC; the unserialize is AES-256-GCM DB option, admin/webhook gated ----
 ("sigmize","includes/class-auth-manager.php",468,
  "POI axis FP: unserialize target is openssl_decrypt (AES-256-GCM, auth tag) output of a DB option keyed by WP salts; not attacker-reachable. Unauth cookie path uses json_decode after HMAC verify, not unserialize."),
 ("sigmize","includes/class-auth-manager.php",472,
  "POI axis FP: same encrypted-DB-option deserialization path; HMAC-SHA256 hash_equals precedes any decrypt; no attacker-controlled serialized input."),
 ("sigmize","includes/api/class-rest-controller.php",1041,
  "options_write axis FP: option write sits on admin_permissions_check / HMAC-verified webhook routes; the two public routes (__return_true) reach no option write (hex-validated token echo + fixed GDPR consent cookie)."),
]

for tgt,f,l,r in FPS:
    print(f"{kb.mark_manual_fp(tgt, f, l, r):16} {tgt} {f}:{l}")

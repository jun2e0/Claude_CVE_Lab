#!/usr/bin/env python3
"""Close unread candidates from mVDP round 93455 (2026-08-27).
1 confirmed (progress-planner Editor arbitrary plugin install), 9 FP."""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from rt import kb

FPS = [
    ("progress-planner", "classes/utils/class-color-customizer.php", 211,
     "json_decode not unserialize + manage_options+nonce guard on admin_init - not POI"),
    ("progress-planner", "classes/utils/class-color-customizer.php", 198,
     "file_get_contents reads PHP upload tmp_name (server-generated path) not user input + manage_options guard - not LFI"),
    ("progress-planner", "classes\\rest\\class-tasks.php", 54,
     "permission_callback __return_true but validate_token enforces stored secret token - intentional public API, not missing authz"),
    ("taxonomy-chain-menu", "index.php", 44,
     "nopriv handler returns only public taxonomy terms (get_terms) - no sensitive data exposed, not BAC"),
    ("smart-blocks", "smart-blocks.php", 111,
     "sb_blocks_save guarded by check_ajax_referer + current_user_can(manage_options) - properly auth-gated"),
    ("smart-blocks", "inc/template-library.php", 84,
     "wp_remote_get URL behind permission_callback current_user_can(edit_posts) - auth-gated Contributor+ template import, not exploitable SSRF"),
    ("impressum", "inc/class-admin.php", 636,
     "admin settings page output - manage_options required to reach - tab content is plugin-defined not user input - admin self-XSS"),
    ("impressum", "inc/class-admin.php", 616,
     "admin settings page - same as 636 - manage_options guard"),
    ("impressum", "inc/class-admin.php", 627,
     "admin settings page - same as 636 - manage_options guard"),
]

closed = 0
for target, file, line, reason in FPS:
    result = kb.mark_manual_fp(target, file, line, reason)
    print(f"  {target}  {file}:{line}  -> {result}")
    if result == "ok":
        closed += 1

print(f"\nClosed {closed}/{len(FPS)} FP candidates.")

# Record chaining on the confirmed finding
CONFIRMED_ID = None
for e in kb.load_findings():
    if (e.get("target") == "progress-planner"
            and "class-plugin-installer" in str(e.get("file", ""))
            and str(e.get("status", "")).lower() == "confirmed"):
        CONFIRMED_ID = e.get("id")
        break

if CONFIRMED_ID:
    print(f"\nConfirmed finding id: {CONFIRMED_ID}")
    from rt.kb import _read_record, _write_record, FINDINGS_DIR, _now
    rec = _read_record(FINDINGS_DIR, CONFIRMED_ID)
    if rec:
        dyn = rec.get("dynamic", {})
        dyn["escalation_attempted"] = (
            "Editor arbitrary plugin install/activate IS the terminal primitive -> RCE. "
            "An attacker installs a malicious plugin containing arbitrary PHP (webshell). "
            "No further chaining needed: install+activate = code execution on server. "
            "CVSS impact C:H/I:H/A:H with S:C (escapes Editor scope to full server).")
        rec["dynamic"] = dyn
        rec["updated_at"] = _now()
        _write_record(FINDINGS_DIR, CONFIRMED_ID, rec)
        print("  Chaining recorded in dynamic.escalation_attempted")
else:
    print("\nWARNING: confirmed progress-planner finding not found in KB")

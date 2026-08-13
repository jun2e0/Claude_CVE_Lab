"""Round closer (2026-08-13 r5, band 50,000-1,000,000, seed 30030, session rule: Low->FP, report Med/High only).

No confirmed findings. High-install, security-audited plugins; every candidate read to FP/Low.
Reasons are boundary-based, established by reading.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

from rt import kb

SLUGS = [s.strip() for s in
         Path("scripts/_slugs_20260813_r5.txt").read_text(encoding="utf-8").split() if s.strip()]

REASONS = {
    "site-reviews": (
        "Mature GeminiLabs plugin with a router + DI architecture. The two RCE flags are bounded "
        "reflection dispatch, not arbitrary code: ShortcodeOptionManager::get() builds a method name "
        "from $optionName and only call_user_func([$this, $method]) when new ReflectionMethod($this,"
        "$method)->isProtected() - limited to this class's own protected option-builders; "
        "OptionManager.php:199 is a wp_json_encode() export (no callable). The public AJAX router "
        "(wp_ajax_nopriv_..public_action -> routePublicAjaxRequest) runs checkAjaxNonce() before "
        "dispatch, and review submission flows through a dedicated Sanitizer + WP core storage "
        "(wp_insert_post/meta). The ~10 PHP_OBJECT_INJECTION rows are internal (maybe_)serialize of the "
        "plugin's own data in Migrations (one-time, admin), Cache, Tables and optional-integration "
        "controllers (LPFW/MyCred require those plugins). ResponseMetabox::save() checks "
        "wp_verify_nonce('response') and resolves via the DI container (not attacker-decided)."),
    "post-duplicator": (
        "Every REST route (duplicate-post, post-data/{id}, post-full-data/{id}, parent-posts, users) has "
        "a real permission_callback: get_post_data / duplicate_post gate on user_can_duplicate($post), "
        "which requires current_user_can('duplicate_posts') and, for others' posts, "
        "current_user_can('duplicate_others_posts') with per-status option checks; the users route "
        "requires is_user_logged_in() + current_user_can('edit_posts'); ids use is_numeric/absint "
        "validate_callbacks. The two PHP_OBJECT_INJECTION rows are install.php/upgrades.php migration "
        "code (admin, one-time, internal option data)."),
    "auto-terms-of-service-and-privacy-policy": (
        "No action is constructed with nopriv=true (constructor default is false), so there is no "
        "unauthenticated wp_ajax handler; every action's handle() checks capability() + "
        "check_ajax_referer(name,'nonce'). The XSS rows (help.php:85/91) echo $site_name/$site_url/$email "
        "which default to the site's own options and the current admin's email; they are only overridden "
        "by $data = Send_Message->get_data() after the admin submits the nonce-gated bug-report form, so "
        "any reflection is administrator-self and CSRF-blocked - CVSS Low on a manage_options page."),
    "statify": (
        "The one unauthenticated REST route (track/visit, guarded by check_referrer) is the by-design "
        "page-view tracker: referrer/target are filter_var(FILTER_SANITIZE_URL)'d and stored via "
        "$wpdb->insert (parameterized) - no SQLi. Every dashboard query uses $wpdb->prepare (%s/%d), and "
        "js/dashboard.js renders the stored url/host/title via textContent (renderRows: col.textContent "
        "= label), setting link.href = r.url only when /^((https?:)?\\/)?\\//i matches (so javascript: "
        "URIs fall through to textContent) - no stored XSS. The admin views escape with esc_html/"
        "esc_attr throughout."),
}
DEFAULT = ("Entry-point-sweep-only target (engine8 surface 0.0), band 50k-1M. guard_sweep --unauth-only "
           "--sensitive reported no NO-GUARD entry point and no unguarded reach to a credential/hash/backup. "
           "High-install, security-audited plugin (antispam-bee, under-construction-page, headers-security-"
           "advanced-hsts-wp, snapchat-for-woocommerce, etc.); no engine produced a candidate row for it.")

open_findings = [f for f in kb.load_findings() if f.get("target") in SLUGS
                 and f.get("verdict") != "confirmed"]
print("open findings to close:", len(open_findings))
moved = 0
for f in open_findings:
    tgt, fl, line = f.get("target"), f.get("file"), f.get("line")
    if fl is None or line is None:
        continue
    if kb.mark_manual_fp(tgt, fl, int(line), REASONS.get(tgt, DEFAULT)) == "moved":
        moved += 1
print("manual FPs moved:", moved)

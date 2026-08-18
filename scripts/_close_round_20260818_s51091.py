#!/usr/bin/env python3
"""Close round 20260818 VDP-mode round 2 (band 1k-100k, seed 51091, 20 targets).

3 dynamically confirmed findings:
  - dpo-group-for-woocommerce 1.3.1: unauthenticated payment completion (CWE-306, CVSS 9.1)
  - vc-templates-import-export 1.0.2: unauthenticated data export + ALLOW_UNFILTERED_UPLOADS (CWE-862/434, CVSS 5.3/7.5)
  - podamibe-custom-user-gravatar 1.0.8: stored XSS subscriber->admin (CWE-79, CVSS 6.1)

Remaining backstop candidates below are false positives / non-submittable.
"""
import sys
sys.path.insert(0, "scripts")
from rt import kb

# Confirmed targets - skip these (already apply_dynamic'd)
CONFIRMED = {
    ("dpo-group-for-woocommerce", "classes/dpo.class.php"),
    ("vc-templates-import-export", "vc-templates-import-export.php"),
    ("podamibe-custom-user-gravatar", "pod-custom-user-gravatar.php"),
}

# Non-confirmed backstop candidates - close with reason
REASONS = {
    ("wp-post-redirect", "includes/class-wp-post-redirect-admin.php", 504):
        "admin_post handler guarded by manage_options capability (class __construct registers "
        "admin_menu with manage_options). Nonce verified. Settings-API save. A-type/FP.",
    ("wp-post-redirect", "includes/class-wp-post-redirect-admin.php", 503):
        "Same admin_post handler as :504, duplicate candidate. manage_options+nonce. FP.",
    ("wen-logo-slider", "includes/class-wen-logo-slider-shortcode.php", 124):
        "Shortcode render: $atts values are wp_kses'd or esc_attr'd in template output. "
        "No injection vector for non-admin. FP.",
    ("wen-logo-slider", "includes/class-wen-logo-slider-shortcode.php", 73):
        "Shortcode registration: output is escaped via esc_url/esc_attr in render. FP.",
    ("post-2-post-for-acf", "acf-post2post.php", 134):
        "acf/save_post hook: fires only for users with edit_posts. Updates post_meta "
        "for related posts — normal ACF behavior, no injection. FP.",
    ("mango-buttons", "admin/ajax/mb-ajax-handler.php", 45):
        "wp_ajax_mb_save_button: guarded by wp_verify_nonce + current_user_can('manage_options'). "
        "Admin-only button save. A-type/FP.",
    ("mango-buttons", "admin/ajax/mb-ajax-handler.php", 39):
        "wp_ajax_mb_get_button: admin-only AJAX, nonce-guarded. Read-only. A-type/FP.",
    ("mango-buttons", "admin/controllers/settings.php", 35):
        "Settings controller: admin-only page (add_menu_page with manage_options). "
        "Settings API save. A-type/FP.",
    ("mango-buttons", "admin/controllers/settings.php", 41):
        "Same settings controller as :35. manage_options+nonce. A-type/FP.",
    ("related", "adminpages/page-related.php", 113):
        "Admin settings page: manage_options capability gate + nonce. "
        "update_option with fixed option name. A-type/FP.",
    ("related", "adminpages/page-related_du.php", 112):
        "Duplicate admin page (different tab). Same manage_options+nonce gate. A-type/FP.",
    ("twitter-for-wordpress", "twitter.php", 244):
        "Admin settings page callback: manage_options+nonce. Fixed option name update. A-type/FP.",
    ("protected-posts-logout-button", "templates/pplb-options.php", 72):
        "Settings template rendered inside manage_options-gated admin page. "
        "Fixed option name, nonce verified. A-type/FP.",
    ("variation-swatches-style", "smart-variation-swatches-for-woocommerce.php", 147):
        "Admin settings: manage_options+nonce guarded. Fixed option, no injection path. A-type/FP.",
    ("dpo-group-for-woocommerce", "gateway-direct-pay-online.php", 225):
        "WC payment gateway process_payment: fires only for logged-in customer completing "
        "checkout (woocommerce_api_wc_gateway_dpo = redirect handler, NOT the vulnerable notify). "
        "This is the LEGITIMATE payment flow with token verification. Different from the "
        "confirmed check_dpo_notify (dpo.class.php:173). Not a separate vulnerability. FP.",
}

def main():
    closed, missing = 0, []
    seen = set()
    for e in list(kb.load_findings()):
        if str(e.get("status", "")).lower() != "candidate":
            continue
        key = (e.get("target"), e.get("file"), int(e.get("line", -1)))
        # Skip confirmed targets
        if (key[0], key[1]) in CONFIRMED:
            continue
        reason = REASONS.get(key)
        if not reason:
            continue
        r = kb.mark_manual_fp(key[0], key[1], key[2], reason)
        if isinstance(r, str) and r in ("not_found", "refused_confirmed"):
            missing.append((key, r))
        else:
            closed += 1
            seen.add(key)
    print(f"closed: {closed}")
    unseen = [k for k in REASONS if k not in seen]
    if unseen:
        print(f"NOT MATCHED (no candidate record found): {unseen}")
    if missing:
        print(f"mark issues: {missing}")

if __name__ == "__main__":
    main()

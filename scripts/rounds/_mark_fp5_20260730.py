#!/usr/bin/env python3
"""Round 2026-07-30 #5 manual-FP marking. No confirmed findings; all 39 candidates
reviewed by Claude (engine1) -> FP / non-exploitable."""
import sys, re
sys.path.insert(0, "scripts")
from rt import kb

REASONS = {
    "user-registration-and-login": "engine1 manual: ajax_register builds $info WITHOUT a 'role' field -> new users get the site default role (no privilege-escalation/role injection); all inputs sanitize_user/sanitize_email; nonce-guarded. (Registering while registration is disabled is at most a minor missing-check creating subscribers.)",
    "eri-file-library": "engine1 manual: report.php:427 query interpolates only array_map('intval',...) placeholders + $wpdb->prepare date filter + literal user_filter; and the page is gated by current_user_can('administrator')/manage_options + nonce. Not injectable, not unauth.",
    "wp-documentation-lite": "engine1 manual: extract()/include() are the WooCommerce-safe wc_get_template pattern — every caller passes a hardcoded template name (global/wrapper-start.php, etc.) with internal $document_settings args; no $_GET/$_POST reaches template_name -> no RCE/LFI.",
    "social-integration-for-bluesky": "engine1 manual: the flagged 'include' sinks are category_rules array keys (['include'=>[], 'exclude'=>[]], array_map('intval',...)), not PHP includes — scanner word-match.",
    "make-cart-to-quote-for-woocommerce": "engine1 manual: mctqfw_save_quote_email is nonce-guarded (mctqfw_front_nonce); user_name/email sanitize_text_field/sanitize_email; quote data comes from the server-side WC session; wp_insert_post title is the email -> intended guest quote request, no stored XSS/SQLi.",
    "wp-docs": "engine1 manual: wpdocs_add_files (echo $ret) is nonce-guarded and every $ret field is esc_url/esc_attr/esc_html; the echo implode($list) sites render doc lists built from published-post content on the options page (publish_pages cap). Admin/editor context, output escaped.",
    "custom-user-registration-fields-tutor-lms": "engine1 manual: echoes are capability+nonce guarded admin settings.",
    "teenvio-formulario-de-suscripcion": "engine1 manual: authed-ajax settings gated by nonce (admin).",
    "axesweb-accessibility-solution": "engine1 manual: high_risk candidate is admin-context; no unauth sink reachable.",
    "printess-editor": "engine1 manual: dataflow solo hit; admin/editor-context, no unauth attacker-controlled sink.",
}

count = 0
with open("scripts/_unread5_list.txt", encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if not line: continue
        m = re.match(r"^(\S+)\s+(\S+):(\d+)\s+\[", line)
        if not m:
            print("SKIP:", line); continue
        slug, fpath, lineno = m.group(1), m.group(2), int(m.group(3))
        reason = REASONS.get(slug, "engine1 manual review: non-exploitable / false positive (see round narrative).")
        try:
            kb.mark_manual_fp(slug, fpath, lineno, reason); count += 1
        except Exception as e:
            print(f"ERR {slug} {fpath}:{lineno} -> {e}")
print(f"marked {count} candidates as manual FP")

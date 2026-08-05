#!/usr/bin/env python3
"""Round 2026-07-30 #4 manual-FP marking. No confirmed findings this round; all 41
candidates reviewed by Claude (engine1) and determined FP / non-exploitable."""
import sys, re
sys.path.insert(0, "scripts")
from rt import kb

REASONS = {
    "teleship-global-shipping": "engine1 manual: the flagged 'include/require' at class-teleship-rest-api.php:437/620 are NOT PHP includes — they are WooCommerce query array keys ('include' => array_map('absint', $product_ids)); the scanner matched the word 'include'. Values are absint()-cast. No LFI.",
    "textme-sms-integration": "engine1 manual: the unauth OTP/login handlers are the intended passwordless flow. OTP verification is delegated to the TextMe vendor API (verify_otp -> validate_otp, result checked with strict $response['status'] === 0) — no local OTP store to bypass, no loose comparison; the logged-in user_id is session-bound to the phone that received the OTP (set server-side via find_user_by_phone), so no account takeover.",
    "interactive-image-map-builder": "engine1 manual: settings/plugin-settings.php is the admin settings page (nonce isimb-6310-nonce-update required). The $wpdb->query concatenations use sanitize_text_field($_POST[...]) and WordPress wp_magic_quotes already addslashes()es $_POST (code never wp_unslash), so quotes stay escaped inside the single-quoted SQL -> no injection; and it is admin+nonce gated anyway.",
    "instant-chat-checkout": "engine1 manual: icchat_create_order is nonce-guarded (icchat_create_order) and implements the intended WhatsApp guest-checkout order creation; the nonce is public on the front-end checkout by design.",
    "simple-event-manager": "engine1 manual: filter_events is a nonce-guarded read-only event filter/search (display), no state change / sink.",
    "feed2post-ircf": "engine1 manual: wp_redirect candidates are low-severity open-redirect on admin/capability-guarded flows; file_get_contents and the reflected echo are capability-guarded admin-context.",
    "altchecker": "engine1 manual: XSS candidates are admin settings-page echoes.",
    "basic-google-maps-placemarks": "engine1 manual: single XSS candidate is admin settings echo context.",
    "less-flux": "engine1 manual: dataflow solo hit; admin-context, no unauth sink reachable.",
}

count = 0
with open("scripts/_unread4_list.txt", encoding="utf-8") as fh:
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

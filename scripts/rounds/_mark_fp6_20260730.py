#!/usr/bin/env python3
"""Round 2026-07-30 #6 (band 100k-1M) manual-FP marking. No confirmed findings;
all 10 candidates reviewed by Claude (engine1) -> FP / non-exploitable."""
import sys, re
sys.path.insert(0, "scripts")
from rt import kb

REASONS = {
    "happy-elementor-addons": "engine1 manual: twitter_feed_ajax/mailchimp are nonce-guarded (happy_addons_nonce) and the wp_remote_* calls target FIXED vendor hosts (api.twitter.com, mailchimp) — attacker controls only a query parameter (screen_name), not the host -> not SSRF; XSS echoes are of vendor-API/transient data behind the nonce.",
    "instant-images": "engine1 manual: /download REST route requires current_user_can('upload_files') (author+); URL fetch uses wp_safe_remote_get (blocks internal IPs -> SSRF mitigated); wp_upload_bits enforces wp_check_filetype($name) so a disallowed extension (.php) is rejected for non-unfiltered_upload users -> no arbitrary-file-upload/RCE despite attacker-set extension.",
    "permalink-manager": "engine1 manual: the bulk-URI query builds $where from $_POST['ids'] that is wp_unslash+sanitize_text_field+esc_sql and has ALL whitespace stripped (preg_replace '/\\s*/m'), then parsed into numeric ID groups/ranges -> injection is broken; it is an admin Permalink-Manager tools operation, not unauth/low-priv.",
    "enable-media-replace": "engine1 manual: wp_remote_post targets the fixed ShortPixel API endpoint (vendor constant), not an attacker-controlled host -> not SSRF.",
}

count = 0
with open("scripts/_unread6_list.txt", encoding="utf-8") as fh:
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

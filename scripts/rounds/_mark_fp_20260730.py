#!/usr/bin/env python3
"""Round 2026-07-30 manual-FP marking: all 58 candidates reviewed by Claude
(engine1 manual code review) and determined non-exploitable / false positive.
See _bulk_summary_20260730_* manual review narrative for the per-plugin reasoning."""
import sys, re
sys.path.insert(0, "scripts")
from rt import kb

REASONS = {
    "ultimate-slider": "engine1 manual: XSS lines are admin settings-form renders that echo only ternary literals ('nav-tab-active'/checked), not reflected input; BAC ajax gated by check_ajax_referer (default $die=true) with nonces (ewd-us-getting-started/ewd-us-admin-js) localized ONLY on manage_options admin pages -> unreachable by subscriber/anon.",
    "bbp-private-groups": "engine1 manual: settings.php echoes only ternary literals (compares $_GET[tab], echoes 'nav-tab-active' not the value); management_info/plugin-info/user_management render inside the manage_options-gated settings page (rpg_plugin_settings_capability default manage_options); open_redirect behind auth. Admin-context self-XSS at most.",
    "plausible-analytics": "engine1 manual: admin settings/stats page; $shared_link and $field['type'] are plugin-config-derived (not user input); render_{type}_field dispatch constrained to internal field defs.",
    "widgets-for-youtube-video-feed": "engine1 manual: include($selectedTab) is whitelisted via in_array($selectedTab, tab slugs) before use (line 106) and page requires current_user_can('edit_pages'); open_redirects use hardcoded targets behind nonce.",
    "draftseo-ai": "engine1 manual: media_handle_sideload/SSRF reachable only via REST routes gated by verify_api_key (Bearer ds_ + hash_equals, no default key); download uses safe_download_url with reject_unsafe_urls=>true; image URL is SaaS-controlled.",
    "eventadmin-volunteer-management": "engine1 manual: SSRF is wp_remote_post to hardcoded google/hcaptcha verify URL (provider is admin option); unassign ajax meta key bound to get_current_user_id() so a user can only remove their OWN assignment (no IDOR); setcookie behind auth.",
    "klaviyo-for-gravity-forms": "engine1 manual: ajax handlers check pcafe_klaviyo_nonce which is localized ONLY on the manage_options menu page -> subscriber/anon cannot obtain it; install handler also checks install_plugins cap.",
    "logisnap": "engine1 manual: nopriv carrier lookups hit a fixed vendor API (no user-controlled host = no SSRF) / write only to WC session; add_jscript leaks the Google Maps JS API key which is public-by-design front-end value.",
    "ls-ai-image-pipeline": "engine1 manual: authed ajax only dismisses an admin promo notice (admin_notices context) -> no state of security value.",
    "secure-owl-firewall": "engine1 manual: file_put_contents target is an internal generated log path (sswaf_get_log_path, random filename option), not user-controlled; log entry has CR/LF sanitization.",
    "strifebridge-mcp": "engine1 manual: every REST route + MCP handler gated by strong token (bin2hex(random_bytes(32))) via hash_equals, fail-closed when unset; token-in-path route uses show_in_index=false + hash_equals; token access == admin-equivalent so no privilege boundary is crossed.",
    "integration-for-contact-form-7-and-google-sheets": "engine1 manual: call_user_func($tabs[$tab]['function']) is constrained by isset($tabs[$tab]) && is_array(...) to internal tab-definition keys with plugin-defined callbacks (not user-supplied); admin settings page. XSS candidate is auth-gated.",
    "wp-settings": "engine1 manual: echoes only ternary literals (compares $tab, outputs 'nav-tab-active' not the value); admin page.",
}

count = 0
with open("scripts/_unread_20260730_0800.txt", encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        m = re.match(r"^(\S+)\s+(\S+):(\d+)\s+\[", line)
        if not m:
            print("SKIP (no match):", line)
            continue
        slug, fpath, lineno = m.group(1), m.group(2), int(m.group(3))
        reason = REASONS.get(slug, "engine1 manual review: non-exploitable / false positive (see round narrative).")
        try:
            kb.mark_manual_fp(slug, fpath, lineno, reason)
            count += 1
        except Exception as e:
            print(f"ERR {slug} {fpath}:{lineno} -> {e}")

print(f"marked {count} candidates as manual FP")

"""Close round 20260918_081215 (Wordfence mode, band 100-10000, seed 93741) reviewed candidates.

Reasons come from the engine-1 10-agent fan-out (wf_a587f28b-8a0), which read the real source per target
and hunted ONLY Wordfence in-scope classes. 0 in-scope candidates surfaced across all 10 targets; every
recon candidate below was resolved as a scanner FP or a WPScan-only / out-of-scope class. Reasons are keyed
by (slug, scanner-class); one mark_manual_fp call per KB record (repeated file:line rows -> repeated calls).
Run AFTER the fan-out read, never to make the gate green on unread rows.
"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from rt import kb

# (slug, file, line, scanner-class) -- one tuple per KB record (parsed from coverage_reconcile UNREAD list)
ROWS = [
    ('instant-emoji-reactions', 'instant-emoji-reactions.php', 908, 'broken_access_control'),
    ('instant-emoji-reactions', 'instant-emoji-reactions.php', 905, 'broken_access_control'),
    ('instant-emoji-reactions', 'instant-emoji-reactions.php', 235, 'broken_access_control'),
    ('atlant-security', 'includes/modules/Honeypot.php', 195, 'php_object_injection'),
    ('atlant-security', 'includes/modules/RateLimiter.php', 145, 'php_object_injection'),
    ('atlant-security', 'admin/views/post-breach.php', 231, 'xss'),
    ('atlant-security', 'admin/views/post-breach.php', 233, 'xss'),
    ('atlant-security', 'admin/views/login-security.php', 51, 'xss'),
    ('atlant-security', 'includes\\modules\\TwoFA.php', 676, 'broken_access_control'),
    ('atlant-security', 'includes/modules/TwoFA.php', 745, 'broken_access_control'),
    ('atlant-security', 'includes/modules/TwoFA.php', 651, 'broken_access_control'),
    ('atlant-security', 'admin/views/login-security.php', 193, 'xss'),
    ('atlant-security', 'admin/views/post-breach.php', 23, 'xss'),
    ('atlant-security', 'admin/views/login-security.php', 188, 'xss'),
    ('atlant-security', 'includes/modules/TwoFA.php', 905, 'broken_access_control'),
    ('atlant-security', 'includes/modules/CustomLoginURL.php', 58, 'php_object_injection'),
    ('atlant-security', 'includes/modules/TwoFA.php', 192, 'auth_bypass'),
    ('atlant-security', 'admin/Admin.php', 327, 'broken_access_control'),
    ('atlant-security', 'admin/Admin.php', 386, 'options_write'),
    ('atlant-security', 'admin/views/rest-api.php', 49, 'xss'),
    ('atlant-security', 'admin/views/geoip-settings.php', 70, 'xss'),
    ('atlant-security', 'includes/modules/TwoFA.php', 736, 'auth_bypass'),
    ('atlant-security', 'includes/modules/TwoFA.php', 610, 'broken_access_control'),
    ('atlant-security', 'admin/views/post-breach.php', 230, 'xss'),
    ('atlant-security', 'includes/modules/TwoFA.php', 885, 'broken_access_control'),
    ('atlant-security', 'admin/views/outbound-monitor.php', 29, 'xss'),
    ('atlant-security', 'includes/modules/TwoFA.php', 585, 'broken_access_control'),
    ('atlant-security', 'includes/modules/CustomLoginURL.php', 324, 'php_object_injection'),
    ('atlant-security', 'includes/modules/TwoFA.php', 676, 'broken_access_control'),
    ('atlant-security', 'includes/modules/CronGuard.php', 352, 'php_object_injection'),
    ('atlant-security', 'includes/modules/TwoFA.php', 815, 'broken_access_control'),
    ('atlant-security', 'includes/modules/TwoFA.php', 779, 'php_object_injection'),
    ('atlant-security', 'admin/views/login-security.php', 9, 'php_object_injection'),
    ('atlant-security', 'admin/views/rest-api.php', 50, 'xss'),
    ('atlant-security', 'admin/Admin.php', 35, 'broken_access_control'),
    ('atlant-security', 'includes/modules/CustomLoginURL.php', 474, 'options_write'),
    ('atlant-security', 'admin/views/outbound-monitor.php', 28, 'xss'),
    ('atlant-security', 'includes/modules/TwoFA.php', 191, 'auth_bypass'),
    ('atlant-security', 'includes/modules/TwoFA.php', 735, 'auth_bypass'),
    ('atlant-security', 'admin/views/post-breach.php', 232, 'xss'),
    ('atlant-security', 'includes/modules/TwoFA.php', 292, 'php_object_injection'),
    ('atlant-security', 'admin/views/login-security.php', 35, 'xss'),
    ('atlant-security', 'includes/modules/TwoFA.php', 632, 'php_object_injection'),
    ('atlant-security', 'includes/modules/CustomLoginURL.php', 475, 'options_write'),
    ('atlant-security', 'admin/views/login-security.php', 34, 'xss'),
    ('atlant-security', 'includes/modules/TwoFA.php', 212, 'php_object_injection'),
    ('atlant-security', 'includes/modules/TwoFA.php', 716, 'php_object_injection'),
    ('media-bridge-for-etch', 'includes/class-network-admin.php', 54, 'options_write'),
    ('genie-image-ai', 'app\\Api\\Feedback.php', 24, 'broken_access_control'),
    ('genie-image-ai', 'app\\Api\\Feedback.php', 24, 'broken_access_control'),
    ('genie-image-ai', 'app\\Api\\Feedback.php', 24, 'broken_access_control'),
    ('genie-image-ai', 'app\\Api\\Feedback.php', 24, 'broken_access_control'),
    ('genie-image-ai', 'app\\Api\\Feedback.php', 24, 'broken_access_control'),
    ('genie-image-ai', 'app\\Api\\Feedback.php', 24, 'broken_access_control'),
]

REASONS = {
    ('instant-emoji-reactions', 'broken_access_control'):
        "Unauthenticated/subscriber handler touches only the plugin's own '_emoji_reactions' reaction-tally "
        "meta (guest-voting feature - writes an arbitrary published post's tally / reads public counts) or the "
        "caller's own dismiss-notice user-meta timestamp. Missing-Authorization WITHOUT consequential CIA "
        "impact (vote-stuffing / low-value info exposure) = out of Wordfence scope (WPScan-territory at best).",
    ('atlant-security', 'auth_bypass'):
        "The only unauthenticated AJAX are TwoFA aswp_2fa_validate/aswp_2fa_resend; both require a transient "
        "(aswp_2fa_pending_<token>) created ONLY inside on_login() AFTER WordPress verified the password, plus a "
        "per-token HMAC = hash_hmac('sha256', 'aswp_2fa_challenge|'.token, wp_salt('auth')) compared with "
        "hash_equals. An unauthenticated attacker cannot obtain a token or forge the salt-bound nonce, so no "
        "session is minted (enrollment-pending sessions are refused). No auth bypass reachable unauth.",
    ('atlant-security', 'broken_access_control'):
        "Authenticated module/TwoFA AJAX (min logged-in). For this <500-install target only the UNAUTH Critical "
        "version is in scope; these are login-gated (TwoFA self-service handlers additionally scope to the "
        "caller's own user via is_user_logged_in()+get_current_user_id(); Admin handlers gate on manage_options "
        "+ check_ajax_referer). The Subscriber/Customer 'High' version is OUT (<500 installs).",
    ('atlant-security', 'php_object_injection'):
        "PHP-Object-Injection writer sink (engine7 axis) with no usable gadget in the plugin/vendor tree, and no "
        "request-driven unserialize on any unauth/init path; reachable only on authenticated/admin code paths. "
        "POI-without-gadget = out of Wordfence scope.",
    ('atlant-security', 'xss'):
        "Admin settings-page view template rendered only on a manage_options-gated admin screen; stored inputs "
        "are neutralized at storage (sanitize_text_field / esc_url_raw), so at most admin-context reflected/self "
        "output = reflected XSS / admin-only = out of Wordfence scope.",
    ('atlant-security', 'options_write'):
        "update_option behind current_user_can('manage_options') (admin settings save / custom-login-URL "
        "config); not unauth-reachable.",
    ('media-bridge-for-etch', 'options_write'):
        "Network-admin settings option write behind current_user_can('manage_options') + check_admin_referer; "
        "not unauth-reachable (this <500 target admits only the unauthenticated Critical version).",
    ('genie-image-ai', 'broken_access_control'):
        "REST route registered with permission_callback => '__return_true' but the handler enforces "
        "current_user_can('publish_posts') (Author+) plus a wp_rest nonce not obtainable while logged out; not "
        "unauth-reachable, and Author-level = mid-privilege = out of Wordfence scope. (The Author+ IDOR "
        "post-deletion / arbitrary-meta-write are recorded as WPScan-only observations, not Wordfence classes.)",
}

counts = {}
for slug, f, ln, cls in ROWS:
    reason = REASONS.get((slug, cls))
    if not reason:
        print(f"  [SKIP] no reason for ({slug}, {cls}) {f}:{ln}")
        counts["skipped"] = counts.get("skipped", 0) + 1
        continue
    res = kb.mark_manual_fp(slug, f, ln, reason)
    counts[res] = counts.get(res, 0) + 1
    if res not in ("moved",):
        print(f"  [{res}] {slug} {f}:{ln} [{cls}]")
print("closed:", counts, f"(of {len(ROWS)} rows)")

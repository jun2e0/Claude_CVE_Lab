"""Close round 20261002_074356 (Wordfence mode, band 100-50000 stratified 2:2:6,
seeds 19845/19846/19847, standard tier) scanner candidates.

Reasons come from the engine-1 FULL 10-agent fan-out (~1.2M subagent tokens, 10 agents,
0 errors), which independently re-derived each target's attack surface with real grep -rn
and hunted ONLY Wordfence in-scope classes for each target's privilege band. All 10 targets
clean after independent source review: 0 confirmed in-scope. The 13 scanner candidates below
(engines 0/1b/2/4/7/8) were each read at source by the fan-out before closing.

Wordfence scope this round (standard tier):
  Critical (unauthenticated, >=25): SQLi, RCE, file upload->RCE, arbitrary file read/delete,
    arbitrary options update, privesc, missing-auth->critical data, auth-bypass-to-admin, stored XSS
  High (subscriber/customer, >=500): same high-impact classes at low privilege
  Always OUT: SSRF, CSRF, generic Missing-Auth, IDOR, Open Redirect, DoS, business logic,
    gadget-free POI, reflected XSS, limited/safe-filetype upload, clickjacking
  polytranslate-ai (300 installs) = unauth-only band (sub/customer needs >=500)
"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from rt import kb

ROWS = [
    # polytranslate-ai (300 installs, UNAUTH-ONLY band): the two unauth template_redirect
    # output buffers transform the page's OWN rendered HTML (not request input); the string
    # map is admin-set + pll__() translations set by a privileged Polylang translator, and
    # the URL rewrite writes through esc_url(). No unauth-writable source, output escaped.
    ('polytranslate-ai', 'admin/polylang-register-strings.php', 102, 'broken_access_control'),

    # coding-bunny-image-optimizer-lite (600 installs): every update_option lives in the
    # settings handler which early-returns unless current_user_can('manage_options') +
    # check_admin_referer. Admin-only (PR:H), option name/values are the plugin's own config.
    ('coding-bunny-image-optimizer-lite', 'admin/image-optimizer.php', 42, 'options_write'),
    ('coding-bunny-image-optimizer-lite', 'admin/image-optimizer.php', 45, 'options_write'),
    ('coding-bunny-image-optimizer-lite', 'admin/image-optimizer.php', 46, 'options_write'),
    ('coding-bunny-image-optimizer-lite', 'admin/image-optimizer.php', 57, 'options_write'),
    ('coding-bunny-image-optimizer-lite', 'admin/image-optimizer.php', 58, 'options_write'),
    ('coding-bunny-image-optimizer-lite', 'admin/image-optimizer.php', 65, 'options_write'),
    ('coding-bunny-image-optimizer-lite', 'admin/image-optimizer.php', 67, 'options_write'),
    ('coding-bunny-image-optimizer-lite', 'admin/image-optimizer.php', 72, 'options_write'),
    ('coding-bunny-image-optimizer-lite', 'admin/image-optimizer.php', 73, 'options_write'),
    ('coding-bunny-image-optimizer-lite', 'admin/image-optimizer.php', 87, 'options_write'),
    ('coding-bunny-image-optimizer-lite', 'admin/image-optimizer.php', 88, 'options_write'),

    # cf7-antispam (10000 installs): the geoip $_FILES upload sits inside cf7a_sanitize_options(),
    # the register_setting sanitize callback reached only via options.php (manage_options +
    # settings nonce); wp_handle_upload restricts to .mmdb/.tar.gz (limited filetype). OUT on
    # two counts (PR:H admin + limited/safe-filetype upload).
    ('cf7-antispam', 'admin/CF7_AntiSpam_Admin_Customizations.php', 1143, 'file_upload'),
]

REASONS = {
    ('polytranslate-ai', 'broken_access_control'):
        "300 installs = UNAUTH-ONLY band. The two unauth template_redirect output buffers "
        "(link-targets.php, polylang-register-strings.php) transform the page's own rendered "
        "HTML, not request input: the string-replace map is an admin-set option plus pll__() "
        "translations authored by a privileged Polylang translator, and URL rewrites go through "
        "esc_url(). No unauthenticated actor can write either source store; all AJAX handlers are "
        "wp_ajax_ (authed) + nonce + cap-gated (publish_posts/manage_options/edit_theme_options). "
        "No unauth-reachable access-control violation. Out of Wordfence scope.",
    ('coding-bunny-image-optimizer-lite', 'options_write'):
        "600 installs (unauth + subscriber/customer in scope). Every update_option in "
        "image-optimizer.php is reached only through the settings handler, which early-returns "
        "unless current_user_can('manage_options') and passes check_admin_referer. Administrator "
        "only (PR:H), out of scope; option names/values are the plugin's own config, not "
        "attacker-controlled. All 10 AJAX handlers also require manage_options. Out of Wordfence scope.",
    ('cf7-antispam', 'file_upload'):
        "10000 installs. The geoip_dbfile $_FILES upload is inside cf7a_sanitize_options(), the "
        "register_setting('cf7_antispam_options') sanitize callback, which runs only via core "
        "options.php (manage_options + settings-group nonce); the settings page itself bails at "
        "!current_user_can('manage_options'). wp_handle_upload enforces a mime allowlist of "
        ".mmdb/.tar.gz (limited/safe-filetype). OUT on two counts: PR:H admin + limited filetype. "
        "The engine7 'NO-GUARD' reading mis-attributed the Settings-API sanitize callback as an "
        "open entry point. Out of Wordfence scope.",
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
    print(f"  [{res}] {slug} {f}:{ln} [{cls}]")
print("closed:", counts, f"(of {len(ROWS)} rows)")

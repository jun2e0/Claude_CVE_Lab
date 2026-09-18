"""Close round 20260918_111444 (Wordfence mode, band 100-10000, seed 1033326) reviewed candidates.

Reasons come from the engine-1 FULL 10-agent fan-out (wf_1c91cae7-456, 1,116,496 subagent tokens,
10/10 agents, 0 errors), which independently re-derived each target's attack surface with real grep -rn
and hunted ONLY Wordfence in-scope classes. 0 in-scope candidates surfaced across all 10 targets. The
scanner's high-confidence flags were independently spot-checked in source before closing: pcrecruiter
sqli:1641 (get_results of an esc_sql-built query, dev phpcs:ignore), path_traversal:532 (tainted data is
log CONTENT not path), plugnmeet rce:45/70/308 (call_user_func with an INTERNAL sanitizer callable, not
request input), and shopino's openssl_verify !$result pitfall (fan-out dynamically proved -1 unreachable).
Reasons keyed by (slug, scanner-class). Run AFTER the fan-out read, never to green the gate on unread rows.
"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from rt import kb

ROWS = [
    ('omnibus-by-ilabs', 'src/Admin/Product_Perishable_Field.php', 64, 'php_object_injection'),
    ('wpc-advanced-password-protect', 'includes/wpc-core/class-wpc-kit.php', 52, 'plugin_install'),
    ('llms-txt-curator', 'llms-txt-curator.php', 552, 'xss'),
    ('pcrecruiter-extensions', 'includes/class-job-manager.php', 1641, 'sqli'),
    ('pcrecruiter-extensions', 'includes/class-seo-enhancements.php', 1425, 'ssrf'),
    ('pcrecruiter-extensions', 'includes/class-seo-enhancements.php', 1425, 'ssrf'),
    ('pcrecruiter-extensions', 'PCRecruiter-Extensions.php', 2565, 'options_write'),
    ('pcrecruiter-extensions', 'PCRecruiter-Extensions.php', 532, 'path_traversal'),
    ('pcrecruiter-extensions', 'includes/class-seo-enhancements.php', 1461, 'xss'),
    ('pcrecruiter-extensions', 'includes/class-seo-enhancements.php', 1458, 'header_injection'),
    ('plugnmeet', 'helpers/ajaxHelper.php', 45, 'rce'),
    ('plugnmeet', 'helpers/ajaxHelper.php', 70, 'rce'),
    ('plugnmeet', 'admin/class-plugnmeet-admin.php', 308, 'rce'),
    ('plugnmeet', 'admin/partials/plugnmeet-admin-edit-room.php', 21, 'xss'),
    ('plugnmeet', 'admin/class-plugnmeet-room-page.php', 177, 'ssrf'),
    ('extra-product-options-for-woocommerce', 'includes/class-epofw-admin.php', 105, 'broken_access_control'),
    ('extra-product-options-for-woocommerce', 'includes/class-epofw-admin.php', 112, 'broken_access_control'),
    ('extra-product-options-for-woocommerce', 'includes/class-epofw-admin.php', 1841, 'broken_access_control'),
    ('extra-product-options-for-woocommerce', 'includes/class-epofw-admin.php', 2215, 'broken_access_control'),
    ('extra-product-options-for-woocommerce', 'includes/class-epofw-admin.php', 1385, 'broken_access_control'),
    ('extra-product-options-for-woocommerce', 'includes/class-epofw-admin.php', 113, 'broken_access_control'),
    ('extra-product-options-for-woocommerce', 'includes/class-epofw-discount-popup.php', 50, 'broken_access_control'),
    ('extra-product-options-for-woocommerce', 'includes/class-epofw-admin.php', 106, 'broken_access_control'),
    ('extra-product-options-for-woocommerce', 'includes/class-epofw-admin.php', 1369, 'broken_access_control'),
]

REASONS = {
    ('omnibus-by-ilabs', 'php_object_injection'):
        "Product_Perishable_Field.php:64 POI-axis writer sink on the product-save $_POST perishable field, written "
        "on save_post (admin, manage_woocommerce). The plugin has ZERO unauthenticated entry points — all 14 "
        "wp_ajax_ handlers require check_ajax_referer + current_user_can('manage_woocommerce'), and there is no "
        "wp_ajax_nopriv/REST/admin_post/shortcode/dispatcher. No request-driven native unserialize on any unauth "
        "path and no usable gadget. POI-without-gadget + admin-gated (PR:H) = out of Wordfence scope.",
    ('wpc-advanced-password-protect', 'plugin_install'):
        "class-wpc-kit.php:52 (wpc_get_essential_kit) is a wp_ajax_ handler (NO nopriv) nonce-gated on 'wpc_kit', "
        "whose nonce is localized only on manage_options admin pages; a subscriber/customer cannot obtain it, and "
        "the kit install/fetch flow requires manage_options. Not reachable at unauth/subscriber; not an in-scope "
        "class at low privilege.",
    ('llms-txt-curator', 'xss'):
        "llms-txt-curator.php:552 xss-axis. The only unauth-writable persisted value is the crawler-log User-Agent "
        "(sanitize_text_field + 200-char cap, stored only when the UA matches a hardcoded bot regex, tags stripped). "
        "All other rendered content is the plugin's own admin-generated llms.txt served as text/plain behind a "
        "signature-token gate, or admin-authored settings escaped with esc_*. No unauth/subscriber-writable value "
        "reaches an unescaped server-side HTML echo.",
    ('pcrecruiter-extensions', 'sqli'):
        "class-job-manager.php:1641 is $wpdb->get_results($sql) where $sql = build_job_selection_query(). The "
        "builder (1919-2567) wraps every request value in esc_sql() inside single-quoted literals, casts numeric "
        "contexts via (float)/intval, whitelists ORDER BY via a switch (ASC|DESC regex + esc_sql), and normalizes "
        "the sort meta key. The semgrep NotPrepared flag is only on the executor line (the SQL is manually escaped "
        "at the builder; the dev added a phpcs:ignore). No unparameterized request value reaches the query. "
        "(Independently confirmed by direct source read.)",
    ('pcrecruiter-extensions', 'ssrf'):
        "SSRF is ALWAYS out of Wordfence scope. The unauth /logo-image fetch (class-seo-enhancements) is confined to "
        "plugin-set pcrecruiter.net transient mappings (a 32-hex id must match a stored pcr_logo_map_<hash> that "
        "only the plugin writes, host re-validated), so it is not even a usable SSRF. Not hunted in Wordfence mode.",
    ('pcrecruiter-extensions', 'options_write'):
        "PCRecruiter-Extensions.php:2565 update_option is reachable only in the check_access_token()-gated sync "
        "handlers (200-char shared secret compared with hash_equals), the admin settings save (register_setting + "
        "manage_options), or non-security internal caches written server-side. No unauth/subscriber path with an "
        "attacker-chosen option name/value.",
    ('pcrecruiter-extensions', 'path_traversal'):
        "PCRecruiter-Extensions.php:532 (pcrecruiter_sync_log): the tainted request data flows into the CONTENT of "
        "the log write (wp_json_encode($record) via file_put_contents ... FILE_APPEND), NOT the file PATH. The dir/"
        "file are plugin-derived (a fixed sync-log dir under uploads, .htaccess-denied), and the whole sync-log path "
        "is only invoked from the check_access_token()-gated sync handlers. No request-controlled path component; no "
        "traversal at unauth. (Independently confirmed by direct source read.)",
    ('pcrecruiter-extensions', 'xss'):
        "class-seo-enhancements.php:1461 SEO meta/tag render. pcrecruiter is 300 installs (<500), so reflected XSS "
        "is out of scope for this band regardless; and the rendered value is escaped / derived from authenticated-"
        "sync job data, not an unauth-writable stored value reaching an unescaped echo. Out of Wordfence scope.",
    ('pcrecruiter-extensions', 'header_injection'):
        "class-seo-enhancements.php:1458. Header Injection / CORS is NOT a Wordfence in-scope class (always OUT per "
        "the crosshair). Out of Wordfence scope.",
    ('plugnmeet', 'rce'):
        "ajaxHelper.php:45/70 and admin/class-plugnmeet-admin.php:308 are all call_user_func($sanitizer, $value) "
        "where $sanitizer is an INTERNALLY-supplied sanitizer callable (a code constant such as sanitize_text_field/"
        "absint passed by the caller) and $value is the request data being sanitized — the callable is NOT attacker-"
        "controlled. (Independently confirmed by direct source read.) The only genuine RCE-shaped sink (update_client "
        "ZipArchive::extractTo) requires the 'ajax_admin' nonce printed only on manage_options pages. No unauth/"
        "subscriber RCE.",
    ('plugnmeet', 'xss'):
        "admin/partials/plugnmeet-admin-edit-room.php:21 is an admin room-edit settings-page template rendered only "
        "on the manage_options admin screen (PR:H); room data is written only by save_room_data (wp_ajax_, NO nopriv) "
        "and rendered escaped on the public paths. Not an unauth/subscriber-writable value reaching an unescaped "
        "low-privilege render. Out of scope.",
    ('plugnmeet', 'ssrf'):
        "admin/class-plugnmeet-room-page.php:177. SSRF is always out of Wordfence scope, and the outbound request "
        "targets the admin-configured plugNmeet server host (not attacker-controlled). Not hunted in Wordfence mode.",
    ('extra-product-options-for-woocommerce', 'broken_access_control'):
        "The flagged epofw_* ajax handlers and the discount-popup are all authenticated wp_ajax_ actions (NO nopriv) "
        "gated by an admin-context nonce localized only on the manage_options 'epofw-main' page and, for most, "
        "current_user_can('manage_woocommerce'); a subscriber/customer cannot obtain the nonce. The one nonce-skip "
        "on guest add-to-cart (L1266) is CSRF-shape only and its value is sanitize_text_field'd + esc_html'd (no "
        "XSS/consequential-CIA impact). Missing-Authorization / CSRF without impact at low privilege = out of "
        "Wordfence scope.",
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

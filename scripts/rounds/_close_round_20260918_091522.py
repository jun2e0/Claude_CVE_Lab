"""Close round 20260918_091522 (Wordfence mode, band 100-10000, seed 228736) reviewed candidates.

Reasons come from the engine-1 FULL 10-agent fan-out (wf_479afd83-74b, 1,224,545 subagent tokens,
10/10 agents, 0 errors), which independently re-derived each target's attack surface with real grep -rn
and hunted ONLY Wordfence in-scope classes. 0 in-scope candidates surfaced across all 10 targets; every
recon candidate below was resolved as a scanner FP or a WPScan-only / out-of-scope class. Reasons keyed
by (slug, scanner-class); one mark_manual_fp call per KB record (repeated file:line -> repeated calls).
Run AFTER the fan-out read, never to make the gate green on unread rows.
"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from rt import kb

# (slug, file, line, scanner-class) -- one tuple per KB record (parsed from coverage_reconcile UNREAD list)
ROWS = [
    ('agent-abilities-for-mcp', 'includes/option-cache.php', 616, 'options_write'),
    ('cache-using-gzip', 'classes/CUGZ/class-cugz-gzip-cache.php', 885, 'broken_access_control'),
    ('cache-using-gzip', 'classes/CUGZ/class-cugz-gzip-cache.php', 271, 'broken_access_control'),
    ('woo-bigpost-shipping', 'includes/woobigpost-misc-functions.php', 790, 'php_object_injection'),
    ('woo-bigpost-shipping', 'includes/admin/class-woobigpost-admin.php', 53, 'broken_access_control'),
    ('woo-bigpost-shipping', 'includes/cis/woobigpost-cis-functions.php', 553, 'php_object_injection'),
    ('woo-bigpost-shipping', 'includes/admin/class-woobigpost-admin.php', 111, 'php_object_injection'),
    ('woo-bigpost-shipping', 'includes/cis/woobigpost-cis-functions.php', 580, 'ssrf'),
    ('woo-bigpost-shipping', 'includes/woobigpost-misc-functions.php', 1043, 'php_object_injection'),
    ('woo-bigpost-shipping', 'includes/class-woobigpost-public.php', 533, 'xss'),
    ('woo-bigpost-shipping', 'includes/class-woobigpost-shipping-method.php', 53, 'broken_access_control'),
    ('woo-bigpost-shipping', 'includes/class-woobigpost-public.php', 35, 'broken_access_control'),
    ('woo-bigpost-shipping', 'includes/admin/class-woobigpost-admin.php', 107, 'php_object_injection'),
    ('woo-bigpost-shipping', 'includes/cis/woobigpost-cis-functions.php', 585, 'ssrf'),
    ('woo-bigpost-shipping', 'includes/class-woobigpost-public.php', 97, 'php_object_injection'),
    ('woo-bigpost-shipping', 'includes/class-woobigpost-public.php', 23, 'broken_access_control'),
    ('woo-bigpost-shipping', 'includes/admin/class-woobigpost-admin.php', 510, 'php_object_injection'),
    ('affiliate-products-importer-for-woocommerce', 'app/endpoints/v1/class-amazon-api-settings.php', 175, 'php_object_injection'),
    ('affiliate-products-importer-for-woocommerce', 'app/endpoints/v1/class-amazon-api-settings.php', 174, 'php_object_injection'),
    ('affiliate-products-importer-for-woocommerce', 'app/endpoints/v1/class-amazon-api-settings.php', 167, 'php_object_injection'),
    ('affiliate-products-importer-for-woocommerce', 'app/endpoints/v1/class-amazon-api-settings.php', 170, 'php_object_injection'),
    ('affiliate-products-importer-for-woocommerce', 'app/endpoints/v1/class-amazon-api-settings.php', 171, 'php_object_injection'),
    ('affiliate-products-importer-for-woocommerce', 'app/endpoints/v1/class-amazon-api-settings.php', 168, 'php_object_injection'),
    ('affiliate-products-importer-for-woocommerce', 'app/endpoints/v1/class-amazon-api-settings.php', 163, 'php_object_injection'),
    ('affiliate-products-importer-for-woocommerce', 'app/endpoints/v1/class-amazon-api-settings.php', 166, 'php_object_injection'),
    ('tripzzy', 'inc/Core/Ajax/TripAjax.php', 74, 'broken_access_control'),
    ('tripzzy', 'inc/Lib/wordpress-importer/class-wp-import.php', 375, 'xss'),
    ('tripzzy', 'inc/Lib/wordpress-importer/class-wp-import.php', 364, 'privilege_escalation'),
    ('tripzzy', 'inc/Core/Ajax/FormAjax.php', 45, 'broken_access_control'),
    ('tripzzy', 'inc/Core/Ajax/EmailAjax.php', 31, 'broken_access_control'),
    ('tripzzy', 'inc/Core/Ajax/BankTransferAjax.php', 35, 'broken_access_control'),
    ('tripzzy', 'inc/Core/Helpers/MetaHelpers.php', 213, 'options_write'),
    ('tripzzy', 'inc/Core/Ajax/DashboardAjax.php', 47, 'broken_access_control'),
    ('tripzzy', 'inc/Core/Ajax/TripAjax.php', 55, 'broken_access_control'),
    ('tripzzy', 'inc/Admin/InPluginUpdate.php', 60, 'php_object_injection'),
    ('tripzzy', 'inc/Core/Ajax/EmailAjax.php', 30, 'broken_access_control'),
    ('tripzzy', 'inc/Admin/Pointers.php', 122, 'broken_access_control'),
    ('tripzzy', 'inc/Core/Ajax/DashboardAjax.php', 42, 'broken_access_control'),
    ('tripzzy', 'inc/Core/Ajax/CartAjax.php', 38, 'broken_access_control'),
    ('tripzzy', 'inc/Core/Ajax/WishlistsAjax.php', 41, 'broken_access_control'),
    ('tripzzy', 'inc/Admin/Pointers.php', 41, 'broken_access_control'),
    ('tripzzy', 'inc/Core/Ajax/EnquiryAjax.php', 35, 'broken_access_control'),
    ('tripzzy', 'inc/Admin/Pointers.php', 141, 'php_object_injection'),
    ('tripzzy', 'inc/Core/RestApis/BreakpointsRestApi.php', 139, 'options_write'),
    ('tripzzy', 'inc/Core/Ajax/EnquiryAjax.php', 34, 'broken_access_control'),
    ('tripzzy', 'inc/Core/Bases/TaxonomyBase.php', 340, 'php_object_injection'),
    ('tripzzy', 'inc/Core/Bases/TaxonomyBase.php', 346, 'php_object_injection'),
    ('tripzzy', 'inc/Admin/Compatibility/Ajax.php', 14, 'broken_access_control'),
    ('tripzzy', 'inc/Core/Ajax/CouponAjax.php', 161, 'broken_access_control'),
    ('siteward-child', 'includes\\class-omnis-child-endpoint.php', 95, 'broken_access_control'),
    ('docxtowp', 'docxtopost.php', 1030, 'file_upload'),
    ('docxtowp', 'docxtopost.php', 597, 'broken_access_control'),
    ('docxtowp', 'admin/settings-page.php', 28, 'options_write'),
    ('docxtowp', 'docxtopost.php', 410, 'broken_access_control'),
    ('docxtowp', 'admin/settings-page.php', 39, 'options_write'),
]

REASONS = {
    ('agent-abilities-for-mcp', 'options_write'):
        "option-cache.php update_option/aafm_update_option_verified writes only one-time migration / schema-version "
        "flags (hardcoded '1'/schema const) on admin_init/bootstrap; not request-controlled. The operator settings "
        "save is behind current_user_can('manage_options')+check_ajax_referer('aafm_admin'). No unauthenticated/"
        "subscriber option write. Out of Wordfence scope.",
    ('cache-using-gzip', 'broken_access_control'):
        "wp_ajax_cugz_callback (register :271, wp_verify_nonce 'ajax-nonce' :885) has no capability check but IS "
        "nonce-gated, and the nonce is localized only on hooks edit.php / tools_page_cugz_gzip_cache (require "
        "edit_posts/manage_options) -> reachable only at Contributor+ (mid-level = OUT); there is NO wp_ajax_nopriv "
        "counterpart so it is unreachable unauth/subscriber. Its effects are cache clear/regen ops (no security "
        "options, no other users' data). Missing-cap + mid-privilege + low-impact (DoS-ish) = out of Wordfence scope.",
    ('woo-bigpost-shipping', 'php_object_injection'):
        "engine7 POI-axis writer sinks (maybe_unserialize on _product_locations / product-box meta). That meta is "
        "always json_encode'd on write (not PHP-serialized) and written only by admin/subscriber code paths; there "
        "is no attacker-controlled native-unserialize on any unauth path and no usable gadget in the plugin/vendor "
        "tree. POI-without-controllable-gadget = out of Wordfence scope.",
    ('woo-bigpost-shipping', 'broken_access_control'):
        "The 11 nopriv AJAX handlers write only per-visitor WC session keys (address/suburb/postcode) or echo "
        "BigPost API results; woobigpost_order_resync is nopriv-registered but gated by "
        "check_ajax_referer('woobigpost_order_resync_action') whose nonce is printed only on the admin order-edit "
        "metabox (unauth cannot obtain it). The one cap-less admin_action_woobigpost_product_box_update fires behind "
        "wp-admin auth_redirect() -> minimum Subscriber, which at installs=100 (<500) is the OUT 'High' tier, and "
        "writes non-security product/box meta. No unauthenticated consequential-data alteration = out of scope.",
    ('woo-bigpost-shipping', 'ssrf'):
        "cis save/get outbound cURL to the fixed vendor host cis.bigpost.com.au using store-configured credentials; "
        "target host is not attacker-controlled and the trigger is authenticated. SSRF is ALWAYS out of Wordfence "
        "scope (WPScan-only) regardless of impact.",
    ('woo-bigpost-shipping', 'xss'):
        "class-woobigpost-public.php:533 render path: the consignment/metabox output is escaped with esc_html and the "
        "suburb-list HTML is built from the third-party BigPost API response (not attacker input) with $_REQUEST['index'] "
        "esc_attr'd. save_locality_id stores $_POST['woo_bp_suburb'] but it is only read into an API payload array, never "
        "echoed to HTML. No unauth/subscriber-writable value reaches an unescaped server-side echo.",
    ('affiliate-products-importer-for-woocommerce', 'php_object_injection'):
        "engine7 POI-axis rows on class-amazon-api-settings.php (settings save). The plugin has ZERO $wpdb and persists "
        "only via get_option/update_option; these are writer sinks behind permission_callback=edit_permission "
        "(current_user_can('manage_options')) + wp_rest nonce, with no request-driven native unserialize and no usable "
        "gadget. POI-without-gadget + admin-gated = out of Wordfence scope.",
    ('tripzzy', 'broken_access_control'):
        "The nopriv AJAX handlers (enquiry/cart/wishlist/coupon/email/bank-transfer/dashboard) rely on a public/"
        "localized nonce rather than a capability check and touch only non-consequential data: guest booking/enquiry "
        "creation with sanitize_text_field'd fields, per-visitor session state, or public info. WishlistsAjax no-ops "
        "for unauth (get_current_user_id gate); EmailAjax requires a post-bound nonce. The Admin/Pointers and "
        "Admin/Compatibility handlers are manage_options-gated. Missing-Authorization / CSRF WITHOUT consequential "
        "CIA impact = out of Wordfence scope (WPScan-tier at best).",
    ('tripzzy', 'xss'):
        "inc/Lib/wordpress-importer/class-wp-import.php is the bundled WordPress Importer library, invoked ONLY from "
        "ImportExportAjax::import which is gated by Nonce::verify + current_user_can('manage_options'). Not "
        "unauth/subscriber-reachable; the render is admin WXR-import context = admin-only = out of Wordfence scope.",
    ('tripzzy', 'privilege_escalation'):
        "inc/Lib/wordpress-importer/class-wp-import.php:364 is the bundled WordPress Importer author-mapping code, "
        "reachable only from the manage_options-gated import AJAX. Core-importer behavior on an admin-only path, not "
        "an unauthenticated privilege escalation. Out of scope.",
    ('tripzzy', 'options_write'):
        "update_option sinks: BreakpointsRestApi:139 is behind current_user_can('edit_theme_options'); "
        "MetaHelpers:213 writes on admin post-save/setup-wizard; SettingsAjax::update/reset are wp_ajax_ only (no "
        "nopriv) and additionally check manage_options. No security-relevant option is writable unauthenticated.",
    ('tripzzy', 'php_object_injection'):
        "engine7 POI-axis writer sinks (InPluginUpdate:60, Pointers:141, TaxonomyBase:340/346). No request-driven "
        "native unserialize on any unauth/init path and no usable gadget; reachable only on authenticated/admin "
        "update/pointer flows. POI-without-gadget = out of Wordfence scope.",
    ('siteward-child', 'broken_access_control'):
        "REST omnis/v1/request (class-omnis-child-endpoint.php:95) has permission_callback='__return_true' (the "
        "sweep's unguarded-intersect-sensitive flag) BUT the handler runs openssl_verify(canonical payload, sig, "
        "stored dashboard RSA public key, SHA256) with a strict 1!==check + 300s timestamp skew + single-use nonce "
        "before dispatching any action. The dashboard public key is stored by omnis/v1/connect only after "
        "hash_equals against a 32-char one-time wp_generate_password secret (and refuses re-pair when already "
        "connected). An unauthenticated attacker cannot forge the RSA signature or register their own key, so the "
        "sensitive dispatch is not unauth-reachable. Not a missing-authorization finding.",
    ('docxtowp', 'file_upload'):
        "dtpost_ajax_upload_docx (docxtopost.php:1030) is gated by check_ajax_referer('dtpost_nonce','nonce') THEN "
        "current_user_can_use() (needs manage_options OR allowed-role+upload_files); validates is_uploaded_file(), "
        "size, and server-side finfo MIME, routing through wp_handle_upload(). Reachable only at upload_files "
        "(Editor/Admin = PR:H), no _nopriv counterpart, and no PHP/executable write (ZipArchive getFromName, no "
        "extractTo). Out of Wordfence scope (privileged + safe-filetype).",
    ('docxtowp', 'broken_access_control'):
        "All 6 wp_ajax_ handlers (docxtopost.php:410/597 etc.) begin with check_ajax_referer('dtpost_nonce','nonce') "
        "then a capability check (current_user_can_use / manage_options / delete_post); the nonce is localized only "
        "via admin_enqueue_scripts (never exposed unauth/front-end) and there is NO wp_ajax_nopriv. No "
        "unauthenticated or subscriber/customer reach. Out of scope.",
    ('docxtowp', 'options_write'):
        "admin/settings-page.php:28/39 update_option calls run inside the manage_options-gated add_submenu_page "
        "callback plus wp_verify_nonce('dtpost_save_settings'). Not unauth-reachable. Out of scope.",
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

"""Round 2026-07-31 20:00 manual FP batch (band 50k-1M, 20 targets).

Everything except the one confirmed finding (wp-google-map-plugin 4.9.7
check_products_updates, id c29ad63eddcc564d).

Recurring theme this round: FIVE separate blind spots all produce "Guards: none" on a
handler that is in fact guarded, and each needs a different read to resolve:
  1. helper indirection   - the cap check lives in a shared validate helper (forminator)
  2. registration site    - the whole surface is behind a default-false filter (google-listings)
  3. REST args spec       - sanitize_callback runs before the callback (wordpress-popular-posts)
  4. mint site            - nonce-only handler whose nonce is only printed on a cap-gated page
                            (creame-whatsapp-me, real-time-find-and-replace)
  5. allow-list in a var  - $table validated by in_array against a class property (wp-statistics)
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from rt import kb  # noqa: E402

FORMINATOR = (
    "Helper-indirection blind spot. All 16 engine4 'Guards: none' hits route through "
    "forminator_validate_ajax() (library/helpers/helper-core.php:146), which is "
    "check_ajax_referer($action) AND forminator_is_user_allowed($page_slug). With the empty "
    "$page_slug these handlers pass, forminator_get_permission() returns forminator_get_admin_cap() "
    "= 'manage_options' (helper-core.php:14), so every one of them is nonce + manage_options. "
    "Checked the two that would matter most individually rather than trusting the pattern: "
    "save_permissions (class-admin-ajax.php:2896) - the capability-granting writer - opens with "
    "forminator_validate_ajax('forminator_permission_nonce'), and dismiss_welcome (:792) does too "
    "despite ALSO carrying a wp_ajax_nopriv_ registration (:28) - an anonymous caller has no caps, "
    "so the nopriv twin is a wart, not a hole.\n"
    "The unauthenticated upload (wp_ajax_nopriv_forminator_multiple_file_upload, "
    "front-action.php:2313) is public BY DESIGN and its nonce is NOT an access control - "
    "wp_ajax_nopriv_forminator_get_nonce (abstract-class-front-action.php:1217) hands "
    "forminator_submit_form{form_id} to any anonymous caller. So the file-type policy is the only "
    "real control, and it holds: forminator_allowed_mime_types(..., false) "
    "(helper-fields.php:3520) applies a DENY list containing php/php3/php4/php5/phtml/htm/html/"
    "svg/js/exe/sh/asp/jsp, wp_check_filetype() runs on the generated name, check_mime_type() "
    "verifies actual content, is_uploaded_file() is required, and the target name is "
    "wp_unique_filename() + basename() inside wp_upload_dir() - no traversal, no extension control. "
    "Same policy on the second upload path (abstract-class-front-action.php:918).\n"
    "The eval/proc_open hits are vendor libraries under addons/pro/googlesheet/lib/external/ "
    "(phpseclib Blowfish/SymmetricKey codegen, monolog ProcessHandler) - not request-reachable."
)

WPGMP = (
    "wp-google-map-plugin 4.9.7. The ONE real defect this round is recorded separately as "
    "Confirmed (check_products_updates, core/class.initiate-core.php:26/180/205) - these are the "
    "rest.\n"
    "The module models (modules/location/model.location.php, modules/map/*, modules/settings/*) "
    "are reached through the wpgmp_ajax_call dispatcher, which 4.9.7 FIXED: it now opens with "
    "check_ajax_referer('fc-call-nonce') + current_user_can('manage_options') + an allow-list of "
    "5 operations (wp-google-map-plugin.php:605-640). That is the patch for our own 4.9.6 LFI "
    "report, verified in the shipped package, so the deserialize/options_write/path_traversal/"
    "file_delete candidates behind it are now administrator-only.\n"
    "fc_load_template (class.initiate-core.php:32) also gained check_ajax_referer('fc-call-nonce') "
    "+ current_user_can('edit_posts') in this release, plus a 3-value allow-list on "
    "template_type and sanitize_file_name() on the name.\n"
    "fc_communication (:115) is nonce-gated on 'fc_communication' - and that nonce is minted "
    "NOWHERE in the free plugin (grep across the tree returns only the registration), so the "
    "handler is unreachable rather than merely guarded.\n"
    "Two unauthenticated registrations are live but inert: wp_ajax_nopriv_wpgmp_temp_access_ajax "
    "is the Pro-only handler from CVE-2026-8732 (class not shipped in free -> fatal), and "
    "wp_ajax_nopriv_wpgmp_submit_uninstall_reason_action (:105) points at a method "
    "'wpgmp_submit_uninstall_reason_action' that DOES NOT EXIST anywhere in the plugin - only "
    "'..._perform' does - so an anonymous call is an uncaught Error, not a takeover.\n"
    "HARDENING DEBT recorded, not submitted: the authed twin "
    "wpgmp_submit_uninstall_reason_action_perform (:273) calls "
    "wp_verify_nonce($_REQUEST['wpgmp_ajax_nonce'],'wpgmp_ajax_nonce') and THROWS THE RESULT AWAY "
    "- a fourth distinct shape of 'nonce present but not load-bearing'. With no capability check "
    "either, any Subscriber can make the site POST to weplugins.com carrying site URL, WP/plugin "
    "version and THEIR OWN e-mail ($current_user, so no cross-user disclosure). Forced outbound "
    "request + self-referential data only; below every venue's bar."
)

WPVIVID = (
    "wpvivid-backuprestore 0.9.132. 164 entry points, all guarded - guard_sweep reports 0 "
    "NO-GUARD hypotheses. The six wp_ajax_nopriv_ registrations look alarming for a backup plugin "
    "and are the interesting case: wpvivid_restore, wpvivid_get_restore_progress, "
    "wpvivid_do_restore_2, wpvivid_get_restore_progress_2, wpvivid_finish_restore_2, "
    "wpvivid_restore_failed_2. They exist because a restore can log the operator out mid-run "
    "(the source comment says so). Read every one: each opens with "
    "check_ajax_referer('wpvivid_ajax','nonce') followed by current_user_can('manage_options') "
    "and die() (class-wpvivid-restore2.php:604/906/1265/1501, class-wpvivid.php:4095/4307). The "
    "nopriv registration therefore adds no reachability.\n"
    "The fopen/wp_delete_file/header/wp_set_auth_cookie candidates sit behind those same "
    "manage_options handlers. The one eval() in the tree "
    "(includes/zip/class-wpvivid-pclzip.php:4090) is inside a comment."
)

COMPLIANZ = (
    "complianz-gdpr 7.5.1. Nine REST routes with permission_callback '__return_true'; all nine are "
    "public by design and individually gated:\n"
    "- consent-area/(?P<post_id>): returns '' unless the post has the complianz/consent-area "
    "block, and non-published posts require current_user_can('read_post') (rest-api.php:85).\n"
    "- datarequests/: a GDPR data-request form submit, which HAS to accept anonymous input. "
    "Honeypot + is_email() + length caps + sanitize_*; the email goes through $wpdb->prepare(). "
    "Noted but not attacker-controlled: $fieldname is interpolated into that SQL raw - its values "
    "come from apply_filters('cmplz_datarequest_options', array()) keys, i.e. plugin-defined, so "
    "it is a smell rather than an injection.\n"
    "- wsc-scan / wsc-checks webhooks: the strongest of the set. Require cmplz_wsc_status="
    "'enabled', an active scan_id + createdAt, header validation, HMAC-SHA256 over "
    "X-Radar-Timestamp + '.' + raw body with a per-scan secret, a 5-minute replay window, and the "
    "body's data.id must equal the stored scan id. The vendor documents the one gap themselves "
    "(HMAC skipped when no secret is stored yet, backward compat) and bounds it correctly: it "
    "still needs the active scan UUID.\n"
    "- banner/, cookie_data/, documents/, manage_consent_html/, track/: public banner assets and "
    "consent statistics; track/ sanitize_title()s every category and stores consent, which is the "
    "endpoint's purpose."
)

BWPS = (
    "better-wp-security (iThemes/Solid Security) 10.0.3. Both open entry points are secret-gated, "
    "not capability-gated, and that is correct for what they are:\n"
    "- REST ithemes-security/v1 site-scanner/verify-scan (core/modules/site-scanner/REST/REST.php:38) "
    "resolves ITSEC_Site_Scanner_API::get_public_key($request['secret']) and returns WP_Error on a "
    "bad secret; the secret is a stored per-scan key pair, and it is cleared on use.\n"
    "- admin_post_nopriv_itsec-check-loopback (core/modules/global/active.php:123) recomputes "
    "hash_hmac('sha1', \"itsec-check-loopback|{$exp}\", wp_salt()) and compares with hash_equals(), "
    "then rejects expired timestamps. Unforgeable without wp_salt().\n"
    "The remaining xss/high_risk candidates are settings screens behind the plugin's own "
    "capability layer."
)

GLA = (
    "google-listings-and-ads 3.8.1. Registration-site blind spot, twice over.\n"
    "All 14 ConnectionTest.php candidates (12 xss + 2 ssrf) are in a screen whose menu is "
    "registered only when apply_filters('woocommerce_gla_enable_connection_test', false) returns "
    "true - DEFAULT FALSE (src/ConnectionTest.php:91), and the pages themselves ask for "
    "'manage_woocommerce'. Worth stating precisely because the class IS instantiated by default "
    "(AdminServiceProvider.php:109) and its handle_actions() is hooked to admin_init "
    "unconditionally: a Subscriber can reach the function. Every action branch inside it is "
    "however gated on check_admin_referer('connect'|'disconnect'|'wp-status'|'wcs-test'|"
    "'wcs-auth-test'|'wcs-google-manager'), and those nonces are printed only on the "
    "default-disabled, manage_woocommerce-gated page - so they cannot be obtained. HARDENING DEBT: "
    "handle_actions() has no current_user_can() of its own and is not behind the same filter as "
    "its page; the nonce is carrying the whole boundary.\n"
    "PriceBenchmarksController.php:122 is not an LFI - $id goes into an 'include' => [$id] query "
    "arg, not a path, and all three routes use get_permission_callback() -> can_manage()."
)

WPO = (
    "wp-optimize 4.6.1. All 11 candidates are in cache/file-based-page-cache-functions.php, which "
    "is the advanced-cache.php drop-in - it runs on every front-end request, so 'unauthenticated' "
    "is true and the only question is whether the request can steer the path. It cannot: the cache "
    "path is derived from the current URL through wpo_get_url_path() -> wpo_normalize_url_path() "
    "(:2105), which rawurldecode()s in a loop until the string is stable (max 5 passes) and only "
    "THEN replaces './' and '../' with '-'. Decoding before stripping is the correct order, so "
    "%2e%2e%2f and double-encoded variants are normalised first; and because the replacement "
    "character is '-', a single global pass cannot reconstruct a traversal sequence. The readfile() "
    "at :924 serves the cache entry the caller's own URL maps to."
)

WPSTATS = (
    "wp-statistics 14.16.10. Both sqli hits are "
    "includes/admin/class-wp-statistics-admin-export.php:85/113, where $query is built by string "
    "concatenation - hence semgrep's flag and the phpcs:ignore. The table name is the only "
    "request-derived part and it is validated by in_array($table, DB::$db_table) against the "
    "plugin's own table list, with $table set to false on a miss; the whole block is inside "
    "User::Access('manage'). Allow-list in a class property is the shape the taint engine cannot "
    "follow."
)

JOINCHAT = (
    "creame-whatsapp-me (Joinchat) 6.3.2. Joinchat_Admin_Onboard::save() "
    "(admin/class-joinchat-admin-onboard.php:224) is genuinely nonce-only - "
    "check_ajax_referer('joinchat_onboard','nonce',true) with no current_user_can - and it does "
    "update_option(JOINCHAT_SLUG, array_merge(settings, $_POST['data'])), i.e. it overwrites the "
    "plugin's entire settings. Resolved at the mint site, which is where this kind of handler "
    "lives or dies: the 'joinchat_onboard' nonce is created at :164, inside the onboard screen, "
    "and that screen is registered with Joinchat_Util::capability() = 'manage_options' (:32/:34, "
    "class-joinchat-util.php:419). WordPress nonces are user-bound, so a lower role cannot replay "
    "an administrator's token, and the action has no wp_ajax_nopriv_ twin "
    "(class-joinchat.php:237). HARDENING DEBT: the handler should still carry a capability check.\n"
    "The REST rest_track_click route is the public click-tracker; it writes only the plugin's own "
    "counters."
)

WPP = (
    "wordpress-popular-posts 7.4.0. The interesting one is REST "
    "wordpress-popular-posts/v2/views/(?P<id>[\\d]+) GET, permission_callback '__return_true' "
    "(src/Rest/ViewLoggerEndpoint.php:21), whose callback CONCATENATES request parameters into a "
    "shortcode string and calls do_shortcode() on it (:52-60) - "
    "\"[wpp_views_count post_id=... time_quantity=\" . $time_quantity . \"]\". If time_quantity "
    "were free text this would be arbitrary shortcode execution with the output returned to the "
    "caller. It is not: get_views_params() (:334) declares time_quantity as type integer with "
    "sanitize_callback 'absint' and validate_callback 'rest_validate_request_arg', and core runs "
    "those BEFORE the callback. Measured rather than assumed - "
    "GET /wp-json/wordpress-popular-posts/v2/views/1?range=custom&time_quantity=1][wpp_views_count "
    "post_id=1 returns HTTP 400 rest_invalid_param 'time_quantity is not of type integer', while "
    "the benign request returns {\"text\":\"0 views\"}. REST args specs are a guard layer the "
    "scanner does not model.\n"
    "wp_ajax_wpp_reset_thumbnail -> get_default_thumbnail() (src/Admin/Admin.php:1017) only echoes "
    "esc_url() of the plugin's own bundled no_thumb.jpg."
)

NINJA = (
    "ninja-forms 3.14.11. wp_ajax_nopriv_nf_ajax_get_new_nonce -> get_new_nonce() "
    "(includes/AJAX/Controllers/Form.php:184) mints ninja_forms_display_nonce_<ts> for anonymous "
    "callers, which reads like the inverse of the mint-site rule. It is by design: forms are "
    "submitted by logged-out visitors, so the token is a CSRF token for a public action, and its "
    "only consumers are the public submit path (Submission.php:74-96, which re-mints on expiry) "
    "and the JS error logger. Nothing privileged is behind it.\n"
    "wp_ajax_nf_hide_columns -> hide_columns() (includes/Admin/CPT/Submission.php:707) has no "
    "nonce and no capability check, but the write is "
    "update_user_option(wp_get_current_user()->ID, 'manageedit-nf_subcolumnshidden-form-'.absint($form_id), ...) "
    "- the target user is always the CALLER, the meta key is fully constrained by absint(), and "
    "the value is a filtered int/string list. A Subscriber can only rewrite their own column "
    "preference. CSRF-able, self-targeted, no cross-user reach."
)

RTFAR = (
    "real-time-find-and-replace 4.3. far_options_page() writes update_option('far_plugin_settings', "
    "$_POST) at real-time-find-and-replace.php:87 with only check_admin_referer('far_rules_form') "
    "inline - and this plugin rewrites front-end output, so a reachable write would be site-wide "
    "stored XSS. It is not reachable: far_options_page is the render callback of a submenu "
    "registered with the 'activate_plugins' capability (:48), and the nonce it checks is minted by "
    "wp_nonce_field('far_rules_form') on that same page (:100). Administrator-only both ways."
)

SWEEP_CLEAN = (
    "Swept, nothing to read. guard_sweep --sensitive reports no unauthenticated entry point and no "
    "unguarded handler; surface 0.0 here reflects an absent AJAX/REST surface rather than an "
    "unexamined one. addon-elements-for-elementor-page-builder's two nopriv+nonce-only handlers "
    "(eae_add_to_cart, eae_refresh_insta_cache - classes/helper.php:32/53) are public front-end "
    "widget actions: an add-to-cart proxy and an Instagram cache refresh, neither taking a path or "
    "a user id. wcboost-variation-swatches' single [OPEN] hit is a dead registration "
    "(wp_ajax_product_meta_fields -> handler not found)."
)

BY_TARGET = {
    "forminator": FORMINATOR,
    "wp-google-map-plugin": WPGMP,
    "wpvivid-backuprestore": WPVIVID,
    "complianz-gdpr": COMPLIANZ,
    "better-wp-security": BWPS,
    "google-listings-and-ads": GLA,
    "wp-optimize": WPO,
    "wp-statistics": WPSTATS,
    "creame-whatsapp-me": JOINCHAT,
    "wordpress-popular-posts": WPP,
    "ninja-forms": NINJA,
    "real-time-find-and-replace": RTFAR,
    "addon-elements-for-elementor-page-builder": SWEEP_CLEAN,
    "captcha-code-authentication": SWEEP_CLEAN,
    "headers-security-advanced-hsts-wp": SWEEP_CLEAN,
    "polylang": SWEEP_CLEAN,
    "regenerate-thumbnails-advanced": SWEEP_CLEAN,
    "shortpixel-image-optimiser": SWEEP_CLEAN,
    "wcboost-variation-swatches": SWEEP_CLEAN,
    "wp-show-posts": SWEEP_CLEAN,
}

CONFIRMED_KEEP = {"c29ad63eddcc564d"}

ok = skipped = 0
for e in list(kb.load_findings()):
    t = e.get("target")
    if t not in BY_TARGET:
        continue
    if e.get("id") in CONFIRMED_KEEP or e.get("status") == "Confirmed":
        skipped += 1
        continue
    if kb.mark_manual_fp(t, e.get("file"), e.get("line"), BY_TARGET[t]) != "not_found":
        ok += 1

print(f"marked {ok} manual FP(s); kept {skipped} confirmed")

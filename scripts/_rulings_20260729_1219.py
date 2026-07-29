#!/usr/bin/env python
"""engine1 (manual review) rulings for the 2026-07-29 round (installs 50k-500k band).

Every entry below was read in source before being ruled. Reasons are the evidence,
not a label - future scans use them to learn the pattern (kb.mark_manual_fp).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from rt import kb  # noqa: E402

FP = [
    # ---- woo-variation-swatches -------------------------------------------------
    ("woo-variation-swatches", "includes/getwooplugins/class-getwooplugins-plugin-deactivate-feedback.php", 161,
     "A2 hardcoded host: $api_url is the literal vendor endpoint "
     "'https://stats.storepress.com/wp-json/storepress/deactivation' set in send(); no request-controlled "
     "component reaches wp_remote_post. Handler is wp_ajax_ only (no nopriv) + check_ajax_referer."),

    # ---- generateblocks ---------------------------------------------------------
    ("generateblocks", "includes/class-meta-handler.php", 448,
     "G-3 callback not tainted: $callable comes from the plugin's internal meta-getter map, not from the request; "
     "only the id/name arguments are request-derived. REST routes that reach it are gated by "
     "GenerateBlocks_Dynamic_Tag_Security::user_can_author_dynamic_data()."),
    ("generateblocks", "includes/class-save-gate.php", 495,
     "G-3 callback not tainted: $rule['applies'] comes from the internal save-gate rule registry (literal closures), "
     "never from request data."),
    ("generateblocks", "includes/class-save-gate.php", 442,
     "G-3 callback not tainted: $rule['exempt'] is an internally registered closure; request data only flows into "
     "the $content/$context arguments."),

    # ---- categories-images ------------------------------------------------------
    ("categories-images", "templates/admin.php", 22,
     "Not an echo of tainted data: the expression is a COMPARISON "
     "(echo $active_tab == 'settings' ? 'active' : '') so the emitted string is one of two literals."),
    ("categories-images", "templates/admin.php", 39,
     "Same as :22 - ternary on a comparison, output is a literal class name, never the variable itself."),
    ("categories-images", "templates/admin.php", 48,
     "Same as :22 - ternary on a comparison, output is a literal class name."),
    ("categories-images", "templates/admin.php", 108,
     "Same as :22 - ternary on a comparison, output is a literal class name."),

    # ---- ht-mega-for-elementor --------------------------------------------------
    ("ht-mega-for-elementor", "admin/include/class.newsletter-data.php", 37,
     "process_data() starts with check_ajax_referer('htmega-admin-ajax-request','security') and only accepts an "
     "email which it forwards to the vendor list; no state change beyond update_option('htmega_newsletter_subscribed')."),
    ("ht-mega-for-elementor", "admin/include/class.newsletter-data.php", 38,
     "Same handler as :37 (nopriv twin). Nonce-gated, effect limited to a boolean option + vendor newsletter POST."),
    ("ht-mega-for-elementor", "admin/include/class.theme-builder.php", 261,
     "$active is assigned from a literal ('nav-tab-active' or '') a few lines above; $is_pro is a bool. No request "
     "data reaches the echo."),
    ("ht-mega-for-elementor", "extensions/wc-sales-notification/classes/class.sale_notification.php", 20,
     "purchased_products() is the plugin's public social-proof feed. Buyer fields are opt-in "
     "(show_buyer_name/show_city/... default 'off') and the last name is reduced to an initial before output; "
     "read in full at class.sale_notification.php:27-123."),
    ("ht-mega-for-elementor", "admin/include/template-library.php", 33,
     "get_templates_ajax() verifies check_ajax_referer('htmega_actication_verifynonce','nonce'); the nonce is minted "
     "only on the plugin's admin screens. Effect is a cached template list fetch, no state change."),
    ("ht-mega-for-elementor", "includes/helper-function.php", 488,
     "htmega_ajax_register() checks wp_verify_nonce('htmega_register_nonce') AND get_option('users_can_register'), "
     "and builds $user_data with no 'role' key, so registration cannot pick a role - it falls back to default_role."),
    ("ht-mega-for-elementor", "admin/include/class.theme-builder.php", 252,
     "Ternary on a comparison: emits the literal 'nav-tab-active' or ''."),
    ("ht-mega-for-elementor", "includes/helper-function.php", 529,
     "htmega_validation_data() returns wp_json_encode() of messages that are each esc_html()'d first; the echo of a "
     "JSON string with escaped content is not an XSS sink here."),

    # ---- pinterest-for-woocommerce ----------------------------------------------
    ("pinterest-for-woocommerce", "src/API/Base.php", 292,
     "A2 hardcoded host: $request['url'] is assembled from the class's const API_DOMAIN/API_NAMESPACE plus an "
     "internally chosen endpoint path; callers are the plugin's own typed API methods, not request data."),

    # ---- nextend-facebook-connect -----------------------------------------------
    ("nextend-facebook-connect", "NSL/Persistent/Storage/Session.php", 73,
     "maybe_unserialize() over the plugin's OWN site transient (key is the plugin-generated session id). No "
     "attacker-writable path into that transient value, so no object injection."),
    ("nextend-facebook-connect", "admin/admin.php", 104,
     "display_admin_area() is only ever called with literal view names from the switch at admin.php:63-88 "
     "('fix-redirect-uri','debug','test-connection','global-settings','pro-addon','install-pro','providers'). "
     "$view at the include is never request data."),
    ("nextend-facebook-connect", "admin/admin.php", 107,
     "Same call site as :104 - $view is a literal argument, not $_REQUEST."),
    ("nextend-facebook-connect", "admin/templates/global-settings.php", 65,
     "$subview is whitelisted at the top of the same file: in_array($_GET['subview'], $allowedSubviews) else "
     "'general'. Traversal impossible."),
    ("nextend-facebook-connect", "admin/templates/global-settings.php", 39,
     "Ternary on a comparison plus $proBadge which is a literal '<span class=\"nsl-pro-badge\">Pro</span>' or ''."),
    ("nextend-facebook-connect", "admin/templates/global-settings.php", 41,
     "Same as :39 - comparison ternary + literal $proBadge."),
    ("nextend-facebook-connect", "admin/templates/global-settings.php", 43,
     "Same as :39 - comparison ternary + literal $proBadge."),
    ("nextend-facebook-connect", "admin/templates/global-settings.php", 45,
     "Same as :39 - comparison ternary + literal $proBadge."),
    ("nextend-facebook-connect", "admin/templates/global-settings.php", 47,
     "Same as :39 - comparison ternary + literal $proBadge."),
    ("nextend-facebook-connect", "admin/templates/global-settings.php", 55,
     "Same as :39 - comparison ternary + literal $proBadge."),
    ("nextend-facebook-connect", "admin/admin.php", 263,
     "wp_redirect(self::getAdminUrl($view)) - getAdminUrl() builds admin_url('admin.php?page=nextend-social-login') "
     "with add_query_arg, so the destination is always same-origin admin."),
    ("nextend-facebook-connect", "admin/admin.php", 284,
     "Destination is the provider admin object's getUrl(), which likewise builds an admin_url(); $_POST['subview'] "
     "only becomes a query-arg value, not the host."),
    ("nextend-facebook-connect", "admin/admin.php", 841,
     "authorizeBox($view = 'pro-addon') is only invoked with literal arguments; the echoed $view is not request data."),
    ("nextend-facebook-connect", "includes/oauth2.php", 138,
     "A2 hardcoded host: $this->endpointAccessToken is a per-provider constant (e.g. Facebook graph token URL) set "
     "in the provider subclass, not request-controlled."),

    # ---- white-label-cms --------------------------------------------------------
    ("white-label-cms", "includes/Functions.php", 226,
     "G-3 callback not tainted: wlcms_kses() receives $callback from its own callers as a literal sanitiser name "
     "('wp_kses_post' etc.); only $value is data."),
    ("white-label-cms", "includes/classes/Admin_Dashboard.php", 14,
     "hide_vum_dashboard() verifies wp_verify_nonce($_REQUEST['nonce'],'vum_hide_dashboard_nonce'), bails when "
     "get_current_user_id()==0, and writes update_user_meta() for the CALLER only - self-scoped, no cross-user effect."),

    # ---- table-of-contents-plus -------------------------------------------------
    ("table-of-contents-plus", "app/Admin/Notices/Review.php", 20,
     "dismissNotice() runs check_ajax_referer('table-of-contents-plus-dismiss-review','nonce') and writes "
     "update_user_meta(get_current_user_id(), ...) - self-scoped notice dismissal."),

    # ---- wpfront-scroll-top -----------------------------------------------------
    ("wpfront-scroll-top", "includes/settings/class-settings-view-model.php", 403,
     "get_stream_data($stream) is a protected test seam; every production caller passes nothing, so $stream "
     "defaults to the literal 'php://input' (A5 literal read = request body, not LFI)."),

    # ---- query-monitor ----------------------------------------------------------
    ("query-monitor", "collectors/environment.php", 301,
     "exec('whoami') is a literal command with no interpolation; it only runs when $_SERVER['USER'] is empty."),

    # ---- password-protected -----------------------------------------------------
    ("password-protected", "admin/class-recaptcha.php", 576,
     "A2 hardcoded host: literal 'https://www.google.com/recaptcha/api/siteverify'."),
    ("password-protected", "admin/class-recaptcha.php", 615,
     "A2 hardcoded host: literal 'https://www.google.com/recaptcha/api/siteverify' (v3 branch)."),

    # ---- drag-and-drop-multiple-file-upload-contact-form-7 ----------------------
    ("drag-and-drop-multiple-file-upload-contact-form-7", "inc/dnd-upload-cf7.php", 24,
     "dnd_upload_cf7_upload() is gated by check_ajax_referer('dnd-cf7-security-nonce'); the upload is then filtered "
     "by an extension blacklist, CF7's wpcf7_antiscript_file_name() (renames .php -> .php_.txt) and an .htaccess "
     "written into the upload dir denying php/phtml/phar/cgi/pl/py/jsp/asp/sh/exe."),
    ("drag-and-drop-multiple-file-upload-contact-form-7", "inc/dnd-upload-cf7.php", 25,
     "Same handler as :24 (nopriv twin) - a public contact form upload by design; extension gates read in full at "
     "dnd-upload-cf7.php:950-1010."),
    ("drag-and-drop-multiple-file-upload-contact-form-7", "inc/dnd-upload-cf7.php", 1012,
     "move_uploaded_file() destination is path_join($path['upload_dir'], $filename): the folder component is "
     "preg_replace('/[^a-zA-Z0-9_-]/','') (no traversal) and the filename passed sanitize_file_name + "
     "wp_unique_filename + wpcf7_antiscript_file_name."),
    ("drag-and-drop-multiple-file-upload-contact-form-7", "inc/dnd-upload-cf7.php", 75,
     "dnd_cf7_get_unique_id() { print_r($_POST); } is DEAD CODE - grep over the whole plugin shows the function is "
     "never hooked and never called, so the debug dump is unreachable."),
    ("drag-and-drop-multiple-file-upload-contact-form-7", "inc/dnd-upload-cf7.php", 540,
     "dnd_logs() opens a fixed path: dnd_get_upload_dir()['upload_dir'].'/logs.txt'. No request data in the path."),
    ("drag-and-drop-multiple-file-upload-contact-form-7", "inc/dnd-upload-cf7.php", 541,
     "fwrite() to that fixed log file; the message is written to disk, never echoed, so it is not an XSS/traversal sink."),

    # ---- auxin-elements (the two live ones are recorded separately) -------------
    ("auxin-elements", "includes/classes/class-auxels-envato-elements.php", 100,
     "A2 hardcoded host: $this->token_verification_endpoint is a class constant pointing at the vendor API."),
    ("auxin-elements", "admin/includes/admin-hooks.php", 748,
     "echo isset($_GET['activate-phlox-pro']) ? 1 : 0 - the output is the literal 1 or 0, the request value never "
     "reaches the page."),

    # ---- woo-razorpay -----------------------------------------------------------
    ("woo-razorpay", "woo-razorpay.php", 45,
     "admin_post_nopriv_rzp_wc_webhook is unauthenticated by design but RZP_Webhook::process() verifies an "
     "HMAC-SHA256 signature over the raw body with the merchant's webhook secret before any branch runs "
     "(razorpay-webhook.php:105-148); the unprepared query at razorpay-webhook.php:208 sits behind that check."),
    ("woo-razorpay", "includes/razorpay-route.php", 807,
     "Reflected-into-href of $_SERVER['HTTP_REFERER'] on the manage_options-only razorpayTransfers admin screen. "
     "Admin-only reflected XSS is out of VDP scope (protocol F) and browsers percent-encode the quote/angle "
     "characters needed to break the attribute, so no working payload."),
    ("woo-razorpay", "includes/razorpay-route.php", 1252,
     "Echoes transfer ids/sources returned by the Razorpay API on a manage_options-only admin screen; the values are "
     "vendor-controlled, not user input."),
    ("woo-razorpay", "includes/razorpay-route.php", 1285,
     "Echoes _transaction_id post meta written by the gateway itself, on a manage_options-only admin screen."),
    ("woo-razorpay", "includes/razorpay-route.php", 1135,
     "Echoes linked-account numbers/amounts the admin themselves saved, on a manage_options-only admin screen "
     "(self-XSS at worst)."),

    # ---- wp-accessibility -------------------------------------------------------
    ("wp-accessibility", "wp-accessibility-stats.php", 240,
     "wpa_stats_action() verifies wp_verify_nonce('wpa-stats-action') and wpa_add_stats() returns immediately unless "
     "get_option('wpa_track_stats') is non-empty AND, when empty, the caller has manage_options - so the nopriv path "
     "is a no-op on a default install and is the plugin's own opt-in tracking feature when enabled."),
    ("wp-accessibility", "wp-accessibility.php", 1014,
     "echo $nonce where $nonce = wp_nonce_field(..., false) - core-generated markup, not user data."),
    ("wp-accessibility", "wp-accessibility-settings.php", 267,
     "$class is assigned from a comparison on get_option('wpa_toolbar') and is one of the literals "
     "'visible'/'hidden'."),
    ("wp-accessibility", "wp-accessibility-stats.php", 292,
     "$type is normalised to the literal 'view' or 'event' by wpa_stats_action() before it reaches add_query_arg."),
    ("wp-accessibility", "wp-accessibility-stats.php", 294,
     "Same as :292 - $type is one of two literals."),
    ("wp-accessibility", "wp-accessibility-stats.php", 681,
     "$type here is a translated literal ('User Action'/'Page View') chosen by a has_term() test."),
    ("wp-accessibility", "wp-accessibility.php", 826,
     "sprintf() of a translated string with a hardcoded donation URL as the only substitution."),

    # ---- strong-testimonials ----------------------------------------------------
    ("strong-testimonials", "admin/uninstall/class-strong-testimonials-uninstall.php", 24,
     "st_uninstall_plugin() has no capability check (hardening gap) but check_ajax_referer('st_uninstall_plugin') "
     "is required and that nonce is only localised when get_current_screen()->base === 'plugins' "
     "(class-strong-testimonials-uninstall.php:33-47), a screen that needs activate_plugins. A subscriber cannot "
     "obtain a valid token, so the data wipe is not reachable at low privilege."),
    ("strong-testimonials", "admin/challenge/class-wpmtst-challenge-modal.php", 22,
     "wpmtst_challenge_hide only dismisses the admin challenge modal; registration is additionally wrapped in "
     "is_admin() and the effect is an option/user-meta flag with no security value."),
    ("strong-testimonials", "admin/class-strong-testimonials-review.php", 34,
     "Review-notice dismissal handler; effect is a dismissal flag only."),
    ("strong-testimonials", "includes/class-strong-testimonials-form.php", 32,
     "wpmtst_form2 (nopriv) is the public testimonial submission form. form_processor() requires "
     "wp_verify_nonce('wpmtst_form_action'), validates the view id, and any attachment goes through wp_handle_upload "
     "with an upload_mimes filter restricted to jpg/jpeg/jpe/gif/png (restrict_mime(), :460)."),
    ("strong-testimonials", "admin/views.php", 81,
     "Ternary on a comparison of $_GET['mode'] - emits the literal 'class=\"current\"' or ''."),
    ("strong-testimonials", "admin/custom-fields.php", 270,
     "Admin field-builder screen (manage_options); the values echoed are the admin's own saved field definitions."),

    # ---- wp-whatsapp ------------------------------------------------------------
    ("wp-whatsapp", "includes/Settings.php", 42,
     "All njt_wa_* ajax handlers verify check_ajax_referer('njt-wa-nonce','nonce',true) and the nonce is only "
     "localised by admin_enqueue_scripts() when $hook_suffix is one of the plugin's own screens "
     "(Settings.php:148-156), which require the nta_wa_manage / manage_options capability. Missing "
     "current_user_can() in the handlers is a hardening gap, not a reachable BAC."),
    ("wp-whatsapp", "includes/Settings.php", 44, "Same shared gate as Settings.php:42 (set_account_status)."),
    ("wp-whatsapp", "includes/Settings.php", 46, "Same shared gate as Settings.php:42 (save_display_setting)."),
    ("wp-whatsapp", "includes/Settings.php", 47, "Same shared gate as Settings.php:42 (save_design_setting)."),
    ("wp-whatsapp", "includes/Settings.php", 48, "Same shared gate as Settings.php:42 (save_woocommerce_setting)."),
    ("wp-whatsapp", "includes/Settings.php", 49, "Same shared gate as Settings.php:42 (save_analytics_setting)."),
    ("wp-whatsapp", "includes/Settings.php", 50, "Same shared gate as Settings.php:42 (save_url_setting)."),
    ("wp-whatsapp", "includes/Settings.php", 51,
     "Same shared gate as Settings.php:42. save_user_role_setting() does call $role->add_cap('nta_wa_manage'), but "
     "reaching it already requires the plugin-screen nonce, i.e. the caller already holds that capability."),
    ("wp-whatsapp", "includes/Upgrade.php", 43,
     "runRestore() verifies check_ajax_referer('nta_wa_restore_nonce'); the nonce is printed only in the admin "
     "notice rendered for users who can see the plugin's screens."),
    ("wp-whatsapp", "vendor-prefixed/src/License/EDD_SL_Plugin_Updater.php", 386,
     "A1 vendor SDK + A2 hardcoded host: $this->api_url is the store URL passed in by the plugin bootstrap."),
    ("wp-whatsapp", "vendor-prefixed/src/License/EDD_SL_Plugin_Updater.php", 391,
     "A1 vendor SDK: maybe_unserialize() over the licence server's own response sections field; not attacker data "
     "unless the vendor store is compromised."),

    # ---- google-analytics-dashboard-for-wp (ExactMetrics) -----------------------
    ("google-analytics-dashboard-for-wp", "lite/includes/admin/helpers.php", 16,
     "exactmetrics_mark_floatbar_hidden() stores a dismissal timestamp for the CALLER; self-scoped, no cross-user "
     "or site-wide effect."),
    ("google-analytics-dashboard-for-wp", "lite/includes/admin/helpers.php", 281,
     "Admin-menu tooltip dismissal flag; self-scoped."),
    ("google-analytics-dashboard-for-wp", "lite/includes/admin/dashboard-widget.php", 83,
     "save_widget_state() persists the caller's own dashboard widget layout."),
    ("google-analytics-dashboard-for-wp", "lite/includes/admin/dashboard-widget.php", 88,
     "mark_notice_closed() persists a notice dismissal flag."),
    ("google-analytics-dashboard-for-wp", "includes/admin/routes.php", 62,
     "The exactmetrics_vue_* routes run $this->permissions_check() (exactmetrics_save_settings capability) inside "
     "each handler before doing anything."),
    ("google-analytics-dashboard-for-wp", "includes/admin/routes.php", 63,
     "Same shared permissions_check() as routes.php:62."),
    ("google-analytics-dashboard-for-wp", "includes/admin/routes.php", 1106,
     "Settings-import handler: the path read is PHP's own $_FILES tmp_name, and the route is capability-checked; "
     "not an attacker-chosen path."),
    ("google-analytics-dashboard-for-wp", "includes/admin/api-auth.php", 32,
     "onboarding_maybe_authenticate() verifies a nonce and the onboarding flow token; rauthenticate/relay endpoints "
     "in the same file are gated by validate_tt() (a 512-bit server-generated token) and by an HMAC over the "
     "site key, read at api-auth.php:60-210 and :780-820."),
    ("google-analytics-dashboard-for-wp", "includes/connect.php", 32,
     "process() requires hash_hmac('sha512', get_option('exactmetrics_connect_token'), wp_salt()) to match the "
     "supplied oth, and the option only exists while an admin has an in-flight connect flow; the token is deleted "
     "on first use."),
    ("google-analytics-dashboard-for-wp", "includes/admin/ai-charlie-ajax.php", 194,
     "maybe_unserialize() over the plugin's own cache table rows, written by the plugin; no request-writable path."),
    ("google-analytics-dashboard-for-wp", "includes/frontend/frontend.php", 586,
     "printf() of wp_json_encode($filtered_options) - A4 whole-line sanitiser."),
]


def main() -> int:
    ok = bad = 0
    for target, f, line, reason in FP:
        res = kb.mark_manual_fp(target, f, line, reason)
        if res == "moved":
            ok += 1
        else:
            bad += 1
            print(f"!! {res}: {target} {f}:{line}")
    print(f"\nmarked FP: {ok}   not_found: {bad}   (total {len(FP)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""One-shot round closer for the 2026-08-01 00:10 round (band 5,000-50,000, seed 731014)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

from rt import kb
from rt.verifier import VerifiedFinding

TMPFILE = (
    "$_FILES[...]['tmp_name'] is a PHP-managed temp path, not attacker-controlled (protocol G-3). "
    "The call is also behind is_uploaded_file()/a nonce, so there is no file-read primitive here."
)

MANUAL_FPS = [
    # ---------------------------------------------------------------- ultimate-410
    ("ultimate-410", "src/UploadOption.php", 57,
     "fopen(reset($_FILES)['tmp_name']) inside parseCsv(), which starts with "
     "check_ajax_referer('ultimate_410_upload_prepare'). " + TMPFILE),
    ("ultimate-410", "src/UploadOption.php", 108,
     "fopen($_FILES[static::ID]['tmp_name']) inside sanitize(), reached only through the "
     "pre_update_option_ultimate_410_upload filter, i.e. the Settings API save on an "
     "add_options_page(..., 'manage_options', ...) screen. " + TMPFILE),
    # ------------------------------------------------- shipping-simulator-for-woocommerce
    ("shipping-simulator-for-woocommerce", "classes/Admin/Notices.php", 22,
     "donation_notice() returns early unless h::user_is_admin(), and the echoed value is "
     "h::get_template('notice-donation', ...) built from plugin literals plus $pagenow - no "
     "request data reaches the sink."),
    # ------------------------------------------------- smart-wishlist-for-more-convert
    ("smart-wishlist-for-more-convert", "includes/class-wlfmc-api.php", 343, TMPFILE),
    ("smart-wishlist-for-more-convert", "includes/class-wlfmc-ajax-handler.php", 1004, TMPFILE),
    ("smart-wishlist-for-more-convert", "options/class-mct-ajax-handler.php", 56,
     "import_settings() checks current_user_can('manage_options') BEFORE anything else and then "
     "check_ajax_referer('ajax-nonce','key'); the path is get_attached_file(absint($_POST['attachment_id'])), "
     "i.e. a media-library path, not a caller-supplied one."),
    ("smart-wishlist-for-more-convert", "options/class-mct-admin.php", 321,
     "MCT_Admin::save_option() writes update_option($this->options['id'], ...) - the option NAME is the "
     "plugin's own id, and the whole branch is behind wp_verify_nonce($_POST['mct-<section>-nonce'], "
     "'mct-<section>'), minted on the plugin's manage_options settings screen. Keys come from the "
     "plugin's declared field list, not from the request."),
    ("smart-wishlist-for-more-convert", "options/class-mct-admin.php", 370,
     "Same writer as :321 (wizard branch): literal option name + mct nonce on a manage_options screen."),
    ("smart-wishlist-for-more-convert", "includes/integrations/us-core.php", 19,
     "wlfmc_us_core_admin_notice_dismiss() only flips a notice-dismissal flag. No credential, hash, "
     "backup or privilege is reachable - fails the VDP 'significant/sensitive object' bar."),
    # ------------------------------------------------- mechanic-visitor-counter
    ("mechanic-visitor-counter", "wp-statsmechanic.php", 276,
     "echo $ip where $ip = $_SERVER['REMOTE_ADDR'], which the web server sets from the TCP peer - a "
     "client cannot put markup in it (no X-Forwarded-For/Client-IP path in this plugin). Same reason "
     "the unprepared queries at :169/:172/:175 that interpolate $ip are not SQLi."),
    # ------------------------------------------------- mailjet-for-wordpress
    ("mailjet-for-wordpress", "src/includes/SettingsPages/IntegrationsSettings.php", 602,
     "REAL DEFECT but not reachable below administrator, so filed as vendor hardening rather than a "
     "vulnerability. toggleCF7Feature() does update_option($key, ...) with $key taken from the POST "
     "array, i.e. a fully attacker-chosen option NAME - the §H-7-0 'arbitrary options update' shape. "
     "integrations_post_handler() has NO current_user_can(); its only guard is "
     "wp_verify_nonce($_POST['custom_nonce'],'mailjet_integrations_page_html'). That nonce is printed "
     "only by mailjet_integrations_page_html(), the callback of a page MailjetMenu::display_menu() "
     "registers exclusively for holders of 'mailjet_plugin_access' (granted to administrator only, "
     "MailjetActivator.php:27). Measured in the lab: a subscriber GET of "
     "admin.php?page=mailjet_user_access_page / mailjet_connect_account_page / index.php?page=... all "
     "return 403 len=2567 with zero custom_nonce/mailjet_apisecret hits, and POSTing the sibling "
     "admin_post handler with a forged nonce is rejected ('Your permissions don't match'). Same shape "
     "as user_access_post_handler(), which can add_cap('mailjet_plugin_access') to any non-admin role."),
    # ------------------------------------------------- cf7-widget-elementor
    ("cf7-widget-elementor", "helper/helper.php", 84,
     "promotional_notice_dismiss_handler() requires current_user_can('manage_options') but has NO nonce, "
     "so it is CSRF-able against an admin. The write it enables is not significant: the option NAME is "
     "'dismissed-' . $_POST['type'] . '-at', i.e. fixed prefix AND fixed suffix, so no WordPress core "
     "option (users_can_register / default_role / siteurl / ...) can be reached, and the value is a "
     "date string. Worth telling the vendor; below the VDP 'significant impact' bar."),
    ("cf7-widget-elementor", "helper/helper.php", 88,
     "Same handler as :84 - option name is 'dismissed-' . $_POST['type'] . '-never', value literal TRUE. "
     "manage_options required, nonce missing (CSRF), impact not significant."),
    # ------------------------------------------------- woo-satispay
    ("woo-satispay", "wc-satispay.php", 160,
     "header('Location: '.$this->get_return_url($order)) - get_return_url() is WooCommerce's own method "
     "and returns the site's order-received/checkout URL. The request only chooses which branch runs; "
     "it never supplies the location string."),
    # ------------------------------------------------- user-submitted-posts
    ("user-submitted-posts", "user-submitted-posts.php", 560,
     "file_get_contents('https://www.google.com/recaptcha/api/siteverify?secret=...&response='.$response) "
     "- hardcoded host, so neither LFI nor SSRF. (The unsanitised $response in the query string is at "
     "most a captcha-verification quirk, not a file or network primitive.)"),
    ("user-submitted-posts", "user-submitted-posts.php", 569,
     "require_once(USP_PATH .'recaptcha/connect.php') - USP_PATH is a plugin constant and the rest is a "
     "literal. Engine artifact, no variable in the path."),
    ("user-submitted-posts", "user-submitted-posts.php", 1183, TMPFILE),
    ("user-submitted-posts", "user-submitted-posts.php", 1239,
     "file_put_contents() is NOT an arbitrary upload and not traversal. The name is "
     "sanitize_file_name(basename($_FILES[...]['name'])) so no separators survive, the write is inside "
     "in_array(strtolower($ext), ['jpg','jpeg','jpe','gif','png','bmp','tif','tiff','ico','webp','heic',"
     "'heif','svg']) - a server-side extension ALLOWLIST - and usp_check_images() first requires BOTH "
     "getimagesize() and exif_imagetype() to succeed on the temp file, so a non-image body cannot be "
     "written. The 'svg' entry looks dangerous but is unreachable for the same reason: getimagesize() "
     "returns false for SVG, and a GIF/PNG-magic polyglot stops being well-formed XML so a browser "
     "served image/svg+xml will not execute it."),
    ("user-submitted-posts", "user-submitted-posts.php", 1273,
     "wp_insert_attachment() inside the same validated submission flow as :1239 (extension allowlist + "
     "getimagesize/exif_imagetype). Not an arbitrary upload primitive."),
    ("user-submitted-posts", "user-submitted-posts.php", 1293,
     "wp_delete_attachment() only removes attachments this very request created while rolling back a "
     "failed submission - the id is a local variable, never a request parameter."),
    ("user-submitted-posts", "user-submitted-posts.php", 1295,
     "wp_delete_post() on the post this same request just inserted (rollback path). No caller-supplied id."),
    ("user-submitted-posts", "library/plugin-display.php", 56,
     "Admin settings screen echoing the plugin's own values ($version_previous from usp_options, "
     "USP_PLUGIN constant). No request-controlled data."),
    ("user-submitted-posts", "library/plugin-display.php", 81,
     "Same settings screen; the echoed values are plugin constants/translated literals."),
    ("user-submitted-posts", "library/plugin-display.php", 843,
     "Same settings screen footer - echoes USP_PLUGIN, a plugin constant."),
    # ------------------------------------------------- woocommerce-sendinblue
    ("woocommerce-sendinblue-newsletter-subscription", "src/managers/cart-events-manager.php", 159,
     "setcookie('email_id', $email, ...) where $email is $obj_WP_User->data->user_email or "
     "wp_get_current_user()->user_email - a stored, validated address, not request input. No header "
     "injection primitive."),
    ("woocommerce-sendinblue-newsletter-subscription", "src/managers/api-manager.php", 736,
     "save_settings() writes update_option(SENDINBLUE_WC_SETTINGS, $body) - a CONSTANT option name - and "
     "every route registered by register_route() carries permission_callback => validate_api_key(), which "
     "rejects empty credentials first and then requires strict === matches on both the WooCommerce "
     "consumer_secret and consumer_key (so no G-6a empty-string fail-open)."),
    ("woocommerce-sendinblue-newsletter-subscription", "src/managers/api-manager.php", 750,
     "email_settings() writes the constant option SENDINBLUE_WC_EMAIL_SETTINGS behind the same "
     "validate_api_key() consumer key/secret check."),
    ("woocommerce-sendinblue-newsletter-subscription", "src/managers/admin-manager.php", 38,
     "sendinblue_dismiss_security_banner() flips a banner-dismissal flag only. No sensitive object, no "
     "privilege change."),
]

moved = 0
for target, f, line, reason in MANUAL_FPS:
    while kb.mark_manual_fp(target, f, line, reason) == "moved":
        moved += 1
print(f"manual FPs moved: {moved}")

# ------------------------------------------------------- dynamically confirmed
vf = VerifiedFinding(
    plugin="mailjet-for-wordpress", version="6.2.0",
    file="src/includes/SettingsPages/SubscriptionOptionsSettings.php", line=30,
    vuln_class="broken_access_control",
    sink="wp_ajax_resync_mailjet / wp_ajax_get_contact_lists_menu",
    code="add_action('wp_ajax_resync_mailjet', array($this,'ajaxResync')); "
         "add_action('wp_ajax_get_contact_lists_menu', array($this,'getContactListsMenu'));",
    engines=["manual", "dynamic"], agreement=True, guards=[],
    verdict="confirmed", confidence="high",
    rationale=(
        "Both handlers run with NO capability check and NO nonce, so any authenticated user down to "
        "Subscriber can invoke them. getContactListsMenu() returns the site's Mailjet contact lists "
        "(fetched with the site's API credentials), the total WordPress user count and the sync settings. "
        "ajaxResync() calls syncAllWpUsers(), which iterates get_users() and pushes EVERY WordPress "
        "user's e-mail address to the configured Mailjet contact list, additionally issuing 'unsub' for "
        "every user whose first role is 'customer'. guard_sweep --sensitive reports "
        "'guarded: 0 NO-GUARD hypotheses: 5' for this plugin; the other three open actions "
        "(mj_ajax_subscribe incl. its nopriv twin, and get_contact_lists) route to "
        "WooCommerceSettings::subscribeViaAjax(), which takes an arbitrary orderId and echoes the order's "
        "billing e-mail back in its success message - an unauthenticated order-PII enumeration, analysed "
        "statically only because it additionally needs WooCommerce plus the Woo integration option."),
    severity_hint="medium",
    diff=("--- a/src/includes/SettingsPages/SubscriptionOptionsSettings.php\n"
          "+++ b/src/includes/SettingsPages/SubscriptionOptionsSettings.php\n@@\n"
          "+// FIX: both handlers must start with\n"
          "+//   check_ajax_referer('mailjet_subscription_options');\n"
          "+//   if (!current_user_can(UserAccessSettings::ACCESS_CAP_NAME)) wp_send_json_error(null, 403);\n"),
)

kb.record(vf, {"round": "20260801_0010", "band": "5000-50000"})
fid = vf.fingerprint()
dyn = {
    "verdict": "confirmed",
    "method": "authenticated subscriber probe (engine3) + escalation pass",
    "evidence": (
        "Lab WP 7.0.1, mailjet-for-wordpress 6.2.0 the only active plugin, api.mailjet.com and "
        "in-v3.mailjet.com pinned to 127.0.0.1 in the container's /etc/hosts first so no request could "
        "reach the vendor. Subscriber rt_sub_probe (uid 93), cookies minted with wp_generate_auth_cookie(). "
        "First attempt returned 400/'0' for both actions: the handlers are registered inside "
        "MailjetSettings::addMailjetActions() behind "
        "`if (!empty(activate_mailjet_sync) && !empty(mailjet_sync_list))`, so an UNCONFIGURED site does "
        "not expose them (§E-1 - this is the plugin's primary feature, not an exotic setup). After "
        "`wp option update activate_mailjet_sync 1` and `mailjet_sync_list 12345`, the same subscriber "
        "request with NO nonce returned: get_contact_lists_menu -> HTTP 200 "
        "{\"success\":true,\"data\":{\"wpUsersCount\":3,\"mailjetContactLists\":[],"
        "\"mailjetSyncActivated\":\"1\",\"mailjetSyncList\":12345}}, and resync_mailjet -> HTTP 200 "
        "{\"success\":false} (false only because the null-routed API call failed - reaching that return "
        "means syncAllWpUsers() had already walked get_users() and attempted the push). "
        "Negative control: the identical requests with NO cookies return HTTP 400 body '0' for both, "
        "which proves the 200s came from the subscriber session and not from an open endpoint."),
    "escalation_attempted": (
        "Tried to chain Subscriber -> Mailjet API key and it does NOT work; measured, not reasoned. "
        "The plugin has two more handlers with no capability check - "
        "admin_post_user_access_settings_custom_hook (user_access_post_handler(), which calls "
        "$role->add_cap('mailjet_plugin_access') on any non-administrator role) and "
        "admin_post_integrationsSettings_custom_hook (toggleCF7Feature(), which does update_option($key, ...) "
        "with a fully attacker-chosen option NAME). Either would be a privilege-escalation / arbitrary "
        "settings-change primitive, and the API key + secret are printed in plaintext as value=\"\" on "
        "InitialSettings/ConnectAccountSettings. Both are gated by static nonces "
        "('mailjet_user_access_page_html', 'mailjet_integrations_page_html') minted ONLY inside page "
        "callbacks that MailjetMenu::display_menu() registers exclusively for holders of "
        "'mailjet_plugin_access' (administrator only, MailjetActivator.php:27). Measured with the "
        "subscriber cookies: admin.php?page=mailjet_user_access_page, "
        "admin.php?page=mailjet_connect_account_page and index.php?page=mailjet_user_access_page all "
        "return 403 len=2567 with 0 occurrences of custom_nonce/mailjet_apisecret; POSTing "
        "admin-post.php?action=user_access_settings_custom_hook with a forged nonce is rejected with "
        "'Your permissions don't match'; and afterwards "
        "get_role('subscriber')->has_cap('mailjet_plugin_access') is still false. So the escalation stops "
        "at the nonce and the impact stays 'Subscriber reads the Mailjet contact lists and can force a "
        "full push of every WordPress user's e-mail address to the external list'. No CVSS uplift."),
}
print("apply_dynamic:", kb.apply_dynamic(fid, dyn), "id=", fid)
print("done")

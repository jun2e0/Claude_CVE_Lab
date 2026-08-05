"""Ninth manual-FP batch — the remaining targets of the 2026-07-30 50k-200k round.

embedpress · slim-seo · wp-sweep · bdthemes-prime-slider-lite · wp-2fa · defender-security ·
advanced-woo-search · pretty-link · webappick · simple-cloudflare-turnstile · buddypress ·
wp-bulk-delete.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rt import kb  # noqa: E402

EP_REST = (
    "EmbedPress GoogleReviewsRestController: the option writes in save_settings (:463/:479/:487/"
    ":497) sit on routes whose permission_callback is can_manage() = current_user_can("
    "'manage_options') (:221). The only '__return_true' route in the file is "
    "/google-reviews/page (:81), a GET pagination endpoint whose callback just calls "
    "GoogleReviewsRenderer::render_page() over already-public stored reviews - no option write, no "
    "outbound request. The two can_edit() routes (search, preview, = edit_posts) are read-only "
    "lookups that spend the site's Google API quota; Wordfence excludes 'API Key Updates/"
    "Overwrites/Reads' outright and Contributor-level access besides, and Patchstack's BAC "
    "qualifier wants the secret itself, not its use."
)

EP_NOPRIV = (
    "EmbedPress Helper's nopriv handlers (lock_content_form_handler, "
    "embedpress_gutenberg_password_check, loadmore_data_handler) are the frontend content-lock and "
    "load-more endpoints - a visitor submitting the content-lock password or paging a feed is the "
    "feature. FeatureNoticeManager's are admin-notice dismissals, which Wordfence lists as a "
    "common false positive and Patchstack rejects explicitly."
)

EP_MISC = (
    "Core/LocalizationManager.php:593 and EmbedPress/Shortcode.php:1216 emit plugin-generated "
    "values (localization payload, shortcode-rendered embed markup), and "
    "EmbedPress/simple_html_dom.php:164 is the bundled simple_html_dom parser's own internal "
    "handling - it is an HTML parser, not an XML entity resolver, and no plugin path feeds it "
    "request XML. EmbedPress_Plugin_Usage_Tracker and Ends/Back/Handler option writes are admin "
    "settings paths."
)

SLIM_ADMIN = (
    "slim-seo's redirection REST API extends Redirection\\Api\\Base, whose has_permission() is "
    "current_user_can('manage_options') (src/Redirection/Api/Base.php:11), and that is the "
    "permission_callback on the routes - including the delete route. The remaining option writes "
    "(NoCategoryBase, RobotsTxt/Settings, Settings/Settings, Upgrade, Notification) are settings "
    "and upgrade-routine writes on admin screens or on plugin upgrade, with no request-selected "
    "option name. The redirect/header sites in src/Redirection/Redirection.php send the target "
    "stored in the admin-configured redirect rule, not a request parameter."
)

WPSWEEP = (
    "wp-sweep's SQL sits inside the sweep routines, which are reachable only through its two AJAX "
    "actions - both of which reject on ! current_user_can('activate_plugins') "
    "(inc/class-wpsweep.php:159 and :181) - and its REST controller, which uses the same "
    "capability (inc/class-wpsweep-api.php:192). There is no wp_ajax_nopriv_ registration anywhere "
    "in the plugin. The queries themselves are the plugin's own fixed statements over "
    "$wpdb->prefix tables with no request-supplied fragment; deleting orphaned data is the entire "
    "product."
)

BDTHEMES = (
    "bdthemes-prime-slider-lite: the option writes at admin/admin-settings.php:3864-3868 are "
    "preceded by wp_verify_nonce( $_POST['nonce'], 'ps_custom_code_nonce' ) AND "
    "current_user_can( 'manage_options' ), and class-settings-api.php:956 is the WordPress "
    "Settings API save path. The four includes/helper.php echoes output the custom CSS/JS an "
    "administrator saved through that same gate - the plugin even carries inline comments "
    "explaining the deliberate non-escaping. Admin-authored custom code is the feature, and it "
    "requires manage_options (PR:H)."
)

WP2FA = (
    "wp-2fa: the two passkey 'LFI' hits are lines inside "
    "Admin/Methods/passkeys/class-ajax-passkeys.php's sign-in handlers - the include/require token "
    "rule again, not a file operation; that whole flow was read end to end this round and its "
    "wp_set_auth_cookie is reached only after Web_Authn::process_get(), whose every failure path "
    "throws (invalid signature at class-web-authn.php:536). The options_write hits are the "
    "plugin's settings pages and Settings_Utils, i.e. admin screens, and "
    "Authenticator/class-reset-password.php:171 renders the plugin's own reset form."
)

DEFENDER = (
    "defender-security: the plugin_install hits "
    "(extra/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php) are a REST route "
    "whose permission_callback is check_permission() -> has_permission($request, "
    "'activate_plugins') -> current_user_can('activate_plugins') "
    "(extra/plugins-cross-sell-page/core/class-rest-api.php:157). Administrator only.\n"
    "The webauthn hits matter more and were read in full: with the WooCommerce integration on, "
    "defender DOES register wp_ajax_nopriv_defender_webauthn_remove_authenticator - but "
    "remove_authenticator() (src/controller/class-webauthn.php:322) verifies the wpdef_webauthn "
    "nonce and then operates on $user_id = get_current_user_id(). The victim is never selected by "
    "the request, so an unauthenticated caller is user 0 and removes nothing. No IDOR.\n"
    "wp_ajax_nopriv_defender_process_scan is the async self-ping worker: it takes a file lock, "
    "advances a scan an administrator already queued, and returns."
)

AWS = (
    "advanced-woo-search: index_enable / index_disabled / hide_welcome_notice verify "
    "check_ajax_referer('aws_admin_ajax_nonce') but carry NO current_user_can - the nonce is the "
    "only gate. It closes because that nonce is minted in exactly one place "
    "(includes/admin/class-aws-admin.php:154), inside an enqueue guarded by "
    "in_array($_GET['page'], array('aws-options','aws-premium','aws-performance')) - the plugin's "
    "own admin screens, which a Subscriber cannot load. Worth recording as hardening debt: the "
    "capability check is genuinely absent, so if that nonce ever reaches a low-privileged user "
    "this inverts into a real finding."
)

PRETTY_LINK = (
    "pretty-link's redirect engine is the product: src/Redirect/Engine.php:294 and :304 send the "
    "visitor to the destination an administrator configured for that pretty link, and the header() "
    "at :304 already strips CR/LF at the emit boundary as defence in depth. The target is a stored "
    "link row, not a request parameter."
)

TURNSTILE = (
    "simple-cloudflare-turnstile's settings import reads file_get_contents($file['tmp_name']) from "
    "an uploaded settings JSON on the plugin's admin settings screen, after size and content "
    "checks. Admin-only, and the path is PHP's own upload temp name rather than anything the "
    "request names."
)

WPBD = (
    "wp-bulk-delete's wpbd_ajax_run_delete opens with check_ajax_referer('wpbd_ajax_nonce','nonce') "
    "and ! current_user_can('manage_options') -> wp_send_json_error "
    "(includes/ajax-delete-handler.php:28 and :31). The deactivation feedback call posts to the "
    "vendor's fixed endpoint, so it is not SSRF."
)

BP_XSS = (
    "bp-messages/classes/class-bp-messages-notices-admin.php:220 is "
    "echo isset($_GET['success']) ? 'updated' : 'error' - $_GET is used only inside isset(), and "
    "the output is one of two string literals."
)

WEBAPPICK = (
    "FileSystem::saveFile() / WooFeedSaveFile::saveFile() - the unlink() is delete-before-"
    "overwrite inside the feed writer, with $path and $file built from the feed configuration. "
    "Every entry point into that configuration requires manage_woocommerce (PR:H); see the earlier "
    "batch for the handler-by-handler enumeration."
)

FPS = [
    ("embedpress", "EmbedPress/Includes/Classes/GoogleReviewsRestController.php", 463, EP_REST),
    ("embedpress", "EmbedPress/Includes/Classes/GoogleReviewsRestController.php", 479, EP_REST),
    ("embedpress", "EmbedPress/Includes/Classes/GoogleReviewsRestController.php", 487, EP_REST),
    ("embedpress", "EmbedPress/Includes/Classes/GoogleReviewsRestController.php", 497, EP_REST),
    ("embedpress", "EmbedPress/Includes/Classes/GoogleReviewsRenderer.php", 1934, EP_REST),
    ("embedpress", "EmbedPress/Includes/Classes/Helper.php", 35, EP_NOPRIV),
    ("embedpress", "EmbedPress/Includes/Classes/Helper.php", 38, EP_NOPRIV),
    ("embedpress", "EmbedPress/Includes/Classes/Helper.php", 42, EP_NOPRIV),
    ("embedpress", "EmbedPress/Includes/Classes/Helper.php", 294, EP_NOPRIV),
    ("embedpress", "EmbedPress/Includes/Classes/FeatureNoticeManager.php", 58, EP_NOPRIV),
    ("embedpress", "EmbedPress/Includes/Classes/FeatureNoticeManager.php", 59, EP_NOPRIV),
    ("embedpress", "EmbedPress/Includes/Classes/FeatureNoticeManager.php", 60, EP_NOPRIV),
    ("embedpress", "Core/LocalizationManager.php", 593, EP_MISC),
    ("embedpress", "EmbedPress/Shortcode.php", 1216, EP_MISC),
    ("embedpress", "EmbedPress/simple_html_dom.php", 164, EP_MISC),
    ("embedpress", "EmbedPress/Ends/Back/Handler.php", 318, EP_MISC),
    ("embedpress", "EmbedPress/Includes/Classes/Analytics/REST_API.php", 1452, EP_MISC),
    ("embedpress", "EmbedPress/Includes/Classes/EmbedPress_Plugin_Usage_Tracker.php", 782, EP_MISC),

    ("slim-seo", "src/Notification.php", 15, SLIM_ADMIN),
    ("slim-seo", "src/Notification.php", 27, SLIM_ADMIN),
    ("slim-seo", "src/Redirection/Api/Redirects.php", 92, SLIM_ADMIN),
    ("slim-seo", "src/Redirection/Post.php", 100, SLIM_ADMIN),
    ("slim-seo", "src/Redirection/Redirection.php", 109, SLIM_ADMIN),
    ("slim-seo", "src/Redirection/Redirection.php", 141, SLIM_ADMIN),
    ("slim-seo", "src/NoCategoryBase.php", 28, SLIM_ADMIN),
    ("slim-seo", "src/NoCategoryBase.php", 42, SLIM_ADMIN),
    ("slim-seo", "src/RobotsTxt/Settings.php", 60, SLIM_ADMIN),
    ("slim-seo", "src/Settings/Settings.php", 104, SLIM_ADMIN),
    ("slim-seo", "src/Upgrade.php", 33, SLIM_ADMIN),
    ("slim-seo", "src/Upgrade.php", 49, SLIM_ADMIN),
    ("slim-seo", "src/Code.php", 44, SLIM_ADMIN),

    ("bdthemes-prime-slider-lite", "admin/admin-settings.php", 3864, BDTHEMES),
    ("bdthemes-prime-slider-lite", "admin/admin-settings.php", 3865, BDTHEMES),
    ("bdthemes-prime-slider-lite", "admin/admin-settings.php", 3866, BDTHEMES),
    ("bdthemes-prime-slider-lite", "admin/admin-settings.php", 3867, BDTHEMES),
    ("bdthemes-prime-slider-lite", "admin/admin-settings.php", 3868, BDTHEMES),
    ("bdthemes-prime-slider-lite", "admin/class-settings-api.php", 956, BDTHEMES),
    ("bdthemes-prime-slider-lite", "includes/helper.php", 580, BDTHEMES),
    ("bdthemes-prime-slider-lite", "includes/helper.php", 588, BDTHEMES),
    ("bdthemes-prime-slider-lite", "includes/helper.php", 607, BDTHEMES),
    ("bdthemes-prime-slider-lite", "includes/helper.php", 615, BDTHEMES),

    ("wp-2fa", "includes/classes/Admin/Methods/passkeys/class-ajax-passkeys.php", 106, WP2FA),
    ("wp-2fa", "includes/classes/Admin/Methods/passkeys/class-ajax-passkeys.php", 266, WP2FA),
    ("wp-2fa", "includes/classes/Admin/SettingsPages/class-settings-page-email.php", 81, WP2FA),
    ("wp-2fa", "includes/classes/Admin/SettingsPages/class-settings-page-new.php", 281, WP2FA),
    ("wp-2fa", "includes/classes/Admin/SettingsPages/class-settings-page-new.php", 415, WP2FA),
    ("wp-2fa", "includes/classes/Utils/class-settings-utils.php", 80, WP2FA),
    ("wp-2fa", "includes/classes/class-wp2fa.php", 1259, WP2FA),
    ("wp-2fa", "includes/classes/Authenticator/class-reset-password.php", 171, WP2FA),
    ("wp-2fa", "", 0, WP2FA),

    ("defender-security", "src/controller/class-scan.php", 110, DEFENDER),
    ("defender-security", "src/controller/class-webauthn.php", 57, DEFENDER),
    ("defender-security", "src/controller/class-webauthn.php", 70, DEFENDER),
    ("defender-security", "src/controller/class-webauthn.php", 74, DEFENDER),
    ("defender-security", "extra/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php", 106, DEFENDER),
    ("defender-security", "extra/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php", 127, DEFENDER),
    ("defender-security", "extra/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php", 133, DEFENDER),

    ("advanced-woo-search", "includes/admin/class-aws-admin-ajax.php", 19, AWS),
    ("advanced-woo-search", "includes/admin/class-aws-admin-ajax.php", 21, AWS),
    ("advanced-woo-search", "includes/admin/class-aws-admin-ajax.php", 23, AWS),
    ("advanced-woo-search", "includes/admin/class-aws-admin-notices.php", 243, AWS),

    ("pretty-link", "src/Redirect/Engine.php", 294, PRETTY_LINK),
    ("pretty-link", "src/Redirect/Engine.php", 304, PRETTY_LINK),

    ("simple-cloudflare-turnstile", "inc/admin/export-import.php", 87, TURNSTILE),

    ("wp-bulk-delete", "includes/ajax-delete-handler.php", 118, WPBD),
    ("wp-bulk-delete", "includes/class-wpbd-plugin-deactivation.php", 129, WPBD),

    ("buddypress", "bp-messages/classes/class-bp-messages-notices-admin.php", 220, BP_XSS),

    ("webappick-product-feed-for-woocommerce", "V5/Utility/FileSystem.php", 66, WEBAPPICK),
    ("webappick-product-feed-for-woocommerce", "includes/classes/class-woo-feed-savefile.php", 138, WEBAPPICK),
]

# wp-sweep: every remaining line is the same admin-gated sweep SQL
for line in (258, 261, 264, 267, 270, 273, 276, 279, 282, 285, 288, 291, 360, 390):
    FPS.append(("wp-sweep", "inc/class-wpsweep.php", line, WPSWEEP))

ok = 0
for target, path, line, reason in FPS:
    while True:
        r = kb.mark_manual_fp(target, path, line, reason)
        if r == "not_found":
            break
        ok += 1
print(f"marked {ok} manual FP(s)")

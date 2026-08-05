"""One-shot round closer for the 2026-08-01 01:05 round (band 5,000-50,000, seed 731015)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

from rt import kb
from rt.verifier import VerifiedFinding

INCLUDE_KEY = (
    "Engine artifact (protocol G-3): the 'include' here is the WP_Query / REST parameter NAME "
    "($request->get_param('include') -> 'post__in'), not an include()/require() statement. No file "
    "path is built anywhere on this path."
)
REMOTE_ADDR = (
    "The echoed value is $_SERVER['REMOTE_ADDR'], which the web server sets from the TCP peer - a "
    "client cannot put markup in it. Not reflected XSS."
)

MANUAL_FPS = [
    # ---------------------------------------------------------- sumup
    ("sumup-payment-gateway-for-woocommerce", "includes/class-wc-sumup-gateway.php", 2337,
     "echo $this->print_error_message($order_access['error']) - the message comes from the plugin's own "
     "validate_order_access_for_checkout() result strings, not from the request."),
    # ---------------------------------------------------------- widget-countdown
    ("widget-countdown", "includes/frontend/Frontend.php", 45,
     "REAL but narrow and not a VDP class. wp_ajax_nopriv_wpda_woo_expire_product is guarded only by "
     "wp_verify_nonce('wpda_woo_expire_'.$product_id), and that nonce is printed into the public product "
     "page (Frontend.php:344), so per G-2 treat it as unauthenticated. It can only set a product to "
     "'outofstock', and only when the admin set wpdevart_countdown_woo_after_expire='out_of_stock', the "
     "product has a per-product countdown, and timer_has_expired() passes - which it always does for "
     "'evergreen' timers ('trust the client'). So an anonymous visitor can force evergreen-countdown "
     "products out of stock early. Inventory tampering on individual products: not 'settings change with "
     "significant impact', not whole-site DoS/deface, no sensitive object. Filed as vendor hardening."),
    ("widget-countdown", "includes/frontend/Frontend.php", 340,
     "echo $this->controller($timer, $theme) where $timer/$theme come from the plugin's own options and "
     "post meta set on a manage_options screen. No request data on this path."),
    ("widget-countdown", "includes/Integration/WooCommerce.php", 35,
     "Same renderer as Frontend.php:340 - timer id/theme are admin-set option/meta values."),
    ("widget-countdown", "includes/admin/PopupController.php", 582,
     "Behind wp_verify_nonce($_POST['countdown_options_nonce'],'countdown_options_nonce'); the option "
     "names are literals and the nonce is minted on the plugin's manage_options settings screen."),
    ("widget-countdown", "includes/admin/StickyBarController.php", 217,
     "Same save path as PopupController.php:582 - literal option names behind the settings-page nonce."),
    # ---------------------------------------------------------- proofreading
    ("proofreading", "admin/partials/proofreading-admin-display.php", 54,
     "proofreading_admin_page_settings_handler() verifies wp_verify_nonce($_POST['nonce'], "
     "'proofreading-admin-menu-save') before the update_option, the option name is a literal, and the "
     "value is length-capped to 2 chars. Settings screen only."),
    ("proofreading", "admin/partials/proofreading-admin-display.php", 73,
     "Same handler/nonce as :54; the $wpdb->delete targets the plugin's own rules-settings table keyed by "
     "a <=2-char lang code."),
    # ---------------------------------------------------------- xo-featured-image-tools
    ("xo-featured-image-tools", "admin.php", 545,
     "echo wp_json_encode($values, JSON_HEX_TAG|JSON_HEX_AMP|JSON_HEX_APOS|JSON_HEX_QUOT) - every "
     "XSS-relevant character is hex-escaped by design."),
    ("xo-featured-image-tools", "admin.php", 558,
     "Values are printed with esc_attr()/esc_html() inside a nonce-protected admin form; the AJAX sibling "
     "checks check_ajax_referer + current_user_can('manage_options')."),
    # ---------------------------------------------------------- icon-element
    ("icon-element", "admin/iconelement-admin.php", 753,
     "rap_rest_activate_plugin()/rap_install_plugin() look unguarded because the check is at REGISTRATION: "
     "every route in rap_register_rest_routes() carries permission_callback => 'rap_permissions_check', "
     "and that function body is `return current_user_can('manage_options');`. Administrator-only, i.e. it "
     "grants nothing an admin cannot already do."),
    ("icon-element", "admin/class-rap-plugin-installer.php", 70,
     "Reached only from the REST routes above, all of which are permission_callback => "
     "rap_permissions_check = current_user_can('manage_options')."),
    ("icon-element", "admin/class-rap-plugin-installer.php", 125,
     "Same: administrator-only via rap_permissions_check."),
    # ---------------------------------------------------------- brave-popup-builder
    ("brave-popup-builder", "lib/rest/rest.php", 991, INCLUDE_KEY),
    ("brave-popup-builder", "lib/rest/rest.php", 1009, INCLUDE_KEY),
    ("brave-popup-builder", "lib/rest/helpers/woocommerce.php", 32, INCLUDE_KEY),
    ("brave-popup-builder", "lib/rest/helpers/woocommerce.php", 44, INCLUDE_KEY),
    ("brave-popup-builder", "lib/rest/helpers/woocommerce.php", 49, INCLUDE_KEY),
    ("brave-popup-builder", "lib/helpers/forms.php", 125,
     "print_r(wp_json_encode(array('sent'=>false,'id'=>$key,...))) - the value is JSON-encoded before it "
     "is printed, and $key is a form-field id from the popup's own stored definition."),
    ("brave-popup-builder", "lib/helpers/forms.php", 129,
     "Same JSON-encoded validation response as :125."),
    ("brave-popup-builder", "lib/helpers/forms.php", 134,
     "Same JSON-encoded validation response as :125."),
    ("brave-popup-builder", "lib/frontend/Popup.php", 448,
     "Second-order candidate through popup_data post meta, which is written only through the REST routes "
     "gated by check_user_permission() = current_user_can('access_brave_menus')."),
    ("brave-popup-builder", "lib/helpers/forms.php", 4,
     "bravepop_form_submission is nonce-only and the nonce is public (G-2), so treat it as unauthenticated - "
     "but that is the plugin's whole purpose (anonymous visitors submit popup forms). $popupID lets a caller "
     "read another popup's own definition via get_post_meta($popupID,'popup_data'); popup definitions are "
     "not a credential/hash/backup, so it misses the VDP BAC bar."),
    ("brave-popup-builder", "lib/helpers/stats.php", 3,
     "bravepop_ajax_popup_viewed writes the popup's own view counter. No sensitive object, no privilege."),
    ("brave-popup-builder", "lib/helpers/stats.php", 4,
     "nopriv twin of stats.php:3 - popup view counter only."),
    ("brave-popup-builder", "lib/helpers/stats.php", 60,
     "bravepop_ajax_popup_complete_goal writes the popup's own goal counter."),
    ("brave-popup-builder", "lib/brave-deal.php", 23,
     "bravepop_deal_ajax dismisses the plugin's promo notice (option flag). No sensitive object."),
    ("brave-popup-builder", "lib/rate-brave.php", 23,
     "bravepop_review_ajax dismisses the plugin's review notice (option flag). No sensitive object."),
    # ---------------------------------------------------------- spice-post-slider
    ("spice-post-slider", "include/view/shortcode.php", 132,
     "The interpolated values are intval()'d or literal branches of a $sps_slider_type comparison inside a "
     "<script> block; nothing request-controlled reaches the output."),
    ("spice-post-slider", "include/view/shortcode.php", 140,
     "Same block as :132 - intval()/literal branches only."),
    # ---------------------------------------------------------- countdown-builder
    ("countdown-builder", "classes/Ajax.php", 16,
     "ycd_dont_show_review_notice / changeReviewPeriod are nonce-gated (check_ajax_referer('ycdReviewNotice')) "
     "and only write the plugin's review-notice state. No sensitive object."),
    ("countdown-builder", "classes/Ajax.php", 17,
     "Same review-notice pair as :16."),
    ("countdown-builder", "classes/Ajax.php", 68, INCLUDE_KEY),
    # ---------------------------------------------------------- super-simple-site-offline-beta
    ("super-simple-site-offline-beta", "template/wp-admin-access.php", 15, REMOTE_ADDR),
    # ---------------------------------------------------------- steadfast-api
    ("steadfast-api", "includes/ajax.php", 14,
     "stdf_delivery_status is nonce-gated (wp_verify_nonce) with no capability check - the recurring "
     "'nonce as authorization' shape. Every stdf nonce is printed on WooCommerce order screens that "
     "already require order-management capabilities (functions.php:367 etc.), so it is not reachable "
     "below shop_manager. Filed as vendor hardening."),
    ("steadfast-api", "includes/ajax.php", 16,
     "std_current_balance: same nonce-only pattern, nonce printed on the order admin screen."),
    ("steadfast-api", "includes/ajax.php", 17,
     "input_custom_amount does update_post_meta($_POST['input_id'],'steadfast_amount',$_POST['input_value']) "
     "with an arbitrary post id - a genuine arbitrary-post-meta write - but it is behind "
     "wp_verify_nonce('stdf_amount'), and that nonce is emitted only in the WooCommerce order list column "
     "(functions.php:367). Not reachable below shop_manager; the meta key is fixed and not security-relevant."),
    ("steadfast-api", "includes/class-admin-menu.php", 43,
     "register_admin_settings_fields() runs on admin_init behind wp_verify_nonce('stdf_settings_nonce') "
     "with no capability check (same hardening note), and the upload goes through wp_handle_upload(), which "
     "applies WordPress's own MIME allowlist - so there is no path/extension control and it is not an "
     "arbitrary file upload."),
    ("steadfast-api", "includes/class-admin-menu.php", 46,
     "update_option('stdf_business_logo', $uploaded_image['url']) - literal option name, value is the URL "
     "wp_handle_upload() returned, same nonce gate as :43."),
]

moved = 0
for target, f, line, reason in MANUAL_FPS:
    while kb.mark_manual_fp(target, f, line, reason) == "moved":
        moved += 1
print(f"manual FPs moved: {moved}")

# ------------------------------------------------------- dynamically confirmed
vf = VerifiedFinding(
    plugin="brave-popup-builder", version="0.8.6",
    file="lib/init.php", line=100,
    vuln_class="broken_access_control",
    sink="bravepop_inline_script() -> esp_nonce / admin_email / bravepop_license_key",
    code="$page = filter_input(INPUT_GET, 'page'); if(!empty($page) && strpos($page, \"bravepop\") === false){ return; }",
    engines=["manual", "dynamic"], agreement=True, guards=[],
    verdict="confirmed", confidence="high",
    rationale=(
        "Two defects that chain. (1) BravePop_Admin::bravepop_inline_script() is hooked on "
        "admin_enqueue_scripts and its only screen check is "
        "`if(!empty($page) && strpos($page,'bravepop')===false){ return; }`. When there is NO ?page= "
        "parameter at all - /wp-admin/profile.php, /wp-admin/index.php, both reachable by a Subscriber - "
        "$page is empty, the early return does not fire, and the block prints esp_nonce, the wp_rest "
        "nonce, get_option('admin_email') and get_option('bingpopup_license_key' -> bravepop_license_key) "
        "into the page for ANY logged-in user. The plugin's own admin page is correctly gated (403), so "
        "the leak is purely the missing screen check. (2) The leaked esp_nonce is the only real guard on "
        "wp_ajax_nopriv_bravepop_ajax_zoho_init_token, because that handler's capability check is inert: "
        "`if(!current_user_can('manage_options') && empty($_POST['client_id']) || empty($_POST['client_secret']) "
        "|| empty($_POST['code']) || empty($_POST['domain']))` parses as "
        "`(!cap && empty(client_id)) || empty(secret) || empty(code) || empty(domain)` because && binds "
        "tighter than ||, so supplying all four parameters makes the whole condition false and the "
        "current_user_can() call has no effect whatsoever."),
    severity_hint="low",
    diff=("--- a/lib/init.php\n+++ b/lib/init.php\n@@\n"
          "+// FIX 1: bail when the screen is not a bravepop screen, including when ?page= is absent:\n"
          "+//   if (empty($page) || strpos($page, 'bravepop') === false) { return; }\n"
          "--- a/lib/rest/helpers/integrations.php\n+++ b/lib/rest/helpers/integrations.php\n@@\n"
          "+// FIX 2: parenthesise, and make the capability check its own statement:\n"
          "+//   if (!current_user_can('manage_options')) { wp_die(); }\n"
          "+//   if (empty($_POST['client_id']) || empty($_POST['client_secret'])\n"
          "+//       || empty($_POST['code']) || empty($_POST['domain'])) { wp_die(); }\n"),
)

kb.record(vf, {"round": "20260801_0105", "band": "5000-50000"})
fid = vf.fingerprint()
dyn = {
    "verdict": "confirmed",
    "method": "authenticated subscriber probe (engine3) + A/B parameter control + escalation pass",
    "evidence": (
        "Lab WP 7.0.1, brave-popup-builder 0.8.6 the only active plugin, accounts.zoho.com/.eu pinned to "
        "127.0.0.1 in the container's /etc/hosts BEFORE any probe so nothing could reach the vendor. "
        "Subscriber rt_sub_probe (uid 94), cookies from wp_generate_auth_cookie(). "
        "LEAK: GET /wp-admin/profile.php -> HTTP 200, and GET /wp-admin/index.php -> HTTP 200, both "
        "containing the inline block; extracted values were 'esp_nonce': \"dc464a9cd6\", "
        "'nonce': \"14e1032a23\", 'admin_email': \"research@localhost.test\", 'lcnse': \"\" (empty in the "
        "free build; this is get_option('bravepop_license_key'), populated on Pro). Control: "
        "GET /wp-admin/admin.php?page=bravepop -> HTTP 403 len=2567 with 0 esp_nonce hits, which shows "
        "the admin PAGE is gated and only the inline script is not. Logged-out frontend GET / -> 0 hits. "
        "PRECEDENCE BUG, three-way A/B on admin-ajax.php as the same subscriber: "
        "(A) action=bravepop_ajax_zoho_init_token with security=<leaked nonce> AND client_id + "
        "client_secret + code + domain -> HTTP 200 body 'FALSE', i.e. the handler ran all the way through "
        "wp_remote_post() to the null-routed Zoho host and printed its else-branch; the "
        "current_user_can('manage_options') did NOT stop a Subscriber. "
        "(B) identical request with client_id OMITTED -> empty body (wp_die fired), because "
        "(!cap && empty(client_id)) was true. "
        "(C) identical request with a forged nonce -> empty body. "
        "B is the decisive control: SUPPLYING a parameter is what makes the capability check disappear."),
    "escalation_attempted": (
        "Could not raise it beyond low. (1) SSRF: the outbound URL is "
        "'https://accounts.zoho.'.$zohoDomain.'/oauth/v2/token?...' and $zohoDomain is whitelisted against "
        "['com','eu','in','com.au','com.cn','jp'] with a fallback to 'com', so the host is not "
        "attacker-controlled - only query-string values are, and they are not urlencoded. Not SSRF. "
        "(2) Response exfiltration: only $data->refresh_token is echoed, and that token corresponds to "
        "credentials the caller supplied themselves, so it leaks nothing belonging to the site. "
        "(3) The other leaked token is the standard wp_rest nonce, but every brave REST route uses "
        "permission_callback => check_user_permission() = current_user_can('access_brave_menus'), which "
        "helpers.php:132 grants to administrator plus any role the admin explicitly adds - a subscriber "
        "does not have it, so the wp_rest nonce buys nothing. (4) guard_sweep --sensitive reports 0 "
        "credential/hash/backup-reaching entry points for this plugin. The impact therefore stays "
        "'any logged-in user reads the site's admin e-mail, the plugin license key and an AJAX nonce, and "
        "can drive one outbound OAuth call'. No CVSS uplift."),
}
print("apply_dynamic:", kb.apply_dynamic(fid, dyn), "id=", fid)
print("done")

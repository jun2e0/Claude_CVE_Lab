"""Round closer (2026-08-13 r4, band 1,000-50,000, seed 30029, session rule: Low->FP, report Med/High only).

No confirmed findings. Every candidate read to FP/Low. Reasons are boundary-based, established by reading.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

from rt import kb

SLUGS = [s.strip() for s in
         Path("scripts/_slugs_20260813_r4.txt").read_text(encoding="utf-8").split() if s.strip()]

REASONS = {
    "searchiq": (
        "siq_admin_ajax is registered on both wp_ajax_ and wp_ajax_nopriv_, but its dispatch is gated by "
        "checkSecurity(): every admin-ajax.php request has is_admin()=true, so checkIfInAdmin() returns "
        "true and checkSecurity takes the `else if (current_user_can(\"activate_plugins\"))` branch - the "
        "frontend/siteNonce branch is dead for this handler. So all tasks (submit_engine, "
        "set_custom_search_page, clear_configuration, ...) require administrator + adminNonce; the nopriv "
        "registration is neutralised. The OPTIONS_WRITE rows (plugin.php:1985/2110, appearance*.php) and "
        "the PHP_OBJECT_INJECTION rows (core.php:2645/2653/2673/3121, plugin.php:1317) are scalar "
        "update_option() setters (no unserialize) reached only through those admin tasks. config.php:44 "
        "AUTH_BYPASS is `$code!=\"\"` - a display-class conditional, not an auth check. Frontend search "
        "uses get_search_query() + esc_attr and proxies to the SearchIQ SaaS (no local SQL)."),
    "events-maker": (
        "get_widget_calendar_month (wp_ajax_nopriv_, public nonce = effectively unauth) passes $_POST['date'] "
        "to display_calendar() and get_events_days(). In display_calendar the date is laundered through "
        "strtotime($date.'-02') -> date('Y m j t', ...) and only the resulting numeric parts are echoed - the "
        "raw value is never reflected (no XSS). In get_events_days the date reaches em_get_events() -> "
        "class-query.php:379, which resets event_start_after/before to the default unless "
        "Helper::is_valid_datetime() accepts it (date_parse with empty errors + strict Y-m-d format) - so a "
        "SQLi payload is rejected before any query. class-ical.php:265 echoes the iCal feed as a "
        "text/calendar attachment download (no browser XSS); wrapper-start/end.php echo the plugin's own "
        "generated markup via a filter (not a stored user value); feature_event checks current_user_can("
        "'edit_events') + nonce + (int) cast and returns json_encode of an int."),
    "wcfm-marketplace-rest-api": (
        "The SQL_INJECTION rows (deliveries-controller:319/336) are COMMENTED-OUT code; the live query at "
        "line 346 is `AND ID = %d` bound via $wpdb->prepare($sql, $delivery_id) - integer placeholder, no "
        "injection. Both delivery routes require is_user_logged_in() and then delegate to $WCFMd->ajax "
        "methods of the WCFM Delivery PREMIUM plugin, which is not present; the residual IDOR-shape (logged-"
        "in user, weak permission_callback) cannot be confirmed without that dependency and its own "
        "capability model."),
    "email-before-download": (
        "The unauth path ebd_ajax (wp_ajax_nopriv_ebd_inline_links, nonce 'ebd' minted on the public "
        "download form) calls Email_Before_Download_DB::get_ajax_links($email) which builds \"...WHERE "
        "email = '$email' AND time_requested > $time\": $email is sanitize_post($_POST)['email'] with NO "
        "wp_unslash, so WP magic quotes keeps a single quote as \\' inside the single-quoted context and it "
        "cannot break out (same discriminator as manage-user-columns, dynamically proven earlier this "
        "session); $time is an int. The SQLI rows at admin/class-email-before-download-table.php:70/92 are "
        "an ORDER BY on the admin WP_List_Table (manage_options page) - administrator self-SQL."),
    "easy-social-sharing": (
        "The SSRF row (functions-ess-sharing.php:230) builds $request_url from a FIXED per-network host "
        "(graph.facebook.com / linkedin.com / pinterest.com / ...) and appends the post's own share URL as "
        "a query value - no attacker-controlled host, so no arbitrary-host SSRF (correctly low confidence). "
        "The nopriv AJAX events (update_single_share, get_all_network_shares_count) are nonce-checked and "
        "only intval(post_id)/ess_clean(network) to bump a share counter (CVSS Low). PHP_OBJECT_INJECTION "
        "rows are install/meta-box option writes with sanitized scalars (no unserialize)."),
    "imagelinks-interactive-image-builder-lite": (
        "Every ajax handler is wp_ajax_ (no nopriv) and checks check_ajax_referer('imagelinks_ajax') + "
        "current_user_can('manage_options') (e.g. plugin.php:517/521), and the 'imagelinks_ajax' nonce is "
        "minted only inside the manage_options admin builder (plugin.php:404/430), so a non-admin cannot "
        "obtain it. The FILE_UPLOAD (marker template save) and BAC rows (982/1036/1080/2131) are therefore "
        "administrator-gated - the axis missed the shared capability guard."),
    "before-after-image-comparison-slider-for-visual-composer": (
        "admin-pages.php:53/82 echo a STATIC message (`__('Custom CSS updated.')`) inside `if (! empty("
        "$_GET['settings-updated']))` - the $_GET value is only tested with !empty(), never echoed, so no "
        "XSS. Settings save goes through options.php + settings_fields (Settings API nonce+cap); pages are "
        "add_menu_page/add_submenu_page. The deactivate-feedback BAC is the standard opt-in survey."),
    "la-poste-pro-expeditions-woocommerce": (
        "The three nopriv parcel-point callbacks (get_points/set_point/get_shipping_method_extra_label) are "
        "nonce-checked (public checkout nonce) and sanitize every field with sanitize_text_field(wp_unslash"
        "()); set_point stores the chosen pickup point only in the caller's OWN WooCommerce session, "
        "openingHours/distance go through json_decode (not unserialize), and get_points delegates the "
        "carrier (an id, not a URL) to the La Poste API - no SQL, no arbitrary-host SSRF, and "
        "sanitize_text_field strips tags so the stored name/address cannot carry stored XSS into the order."),
}
DEFAULT = ("Entry-point-sweep-only target (engine8 surface 0.0). guard_sweep --unauth-only --sensitive "
           "reported no NO-GUARD entry point and no unguarded reach to a credential/hash/backup; targeted "
           "grep on the high-value categories (fake-pay-for-woocommerce=payment, mailster-woocommerce=email, "
           "custom-product-tabs-wp-all-import=import) found no unauthenticated sink. No candidate row was "
           "produced for this target.")

open_findings = [f for f in kb.load_findings() if f.get("target") in SLUGS
                 and f.get("verdict") != "confirmed"]
print("open findings to close:", len(open_findings))
moved = 0
for f in open_findings:
    tgt, fl, line = f.get("target"), f.get("file"), f.get("line")
    if fl is None or line is None:
        continue
    if kb.mark_manual_fp(tgt, fl, int(line), REASONS.get(tgt, DEFAULT)) == "moved":
        moved += 1
print("manual FPs moved:", moved)

#!/usr/bin/env python
"""engine1 (manual review) rulings for the 2026-07-29 17:10 round (second pass, same install band).

Reasons are evidence, not labels. KEEP = true positives folded into a confirmed record
(marked manual_review so they count as read, not as extra confirmations).
"""
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from rt import kb  # noqa: E402

UNREAD = Path(__file__).with_name("_unread_20260729_1710.txt")

# (plugin, file-prefix) -> ruling.  First match wins; None means KEEP (true positive, folded).
RULES = [
    # ---------------- woo-cart-abandonment-recovery (confirmed 12f9d07033dab242) --------
    ("woo-cart-abandonment-recovery", "modules/cart-abandonment/classes/class-cartflows-ca-tracking.php", None,
     "TRUE POSITIVE - this is the registration of the endpoint confirmed as record 12f9d07033dab242 "
     "(wp_ajax[_nopriv]_cartflows_save_cart_abandonment_data). Reproduced: a cookie-less request with a "
     "valid anonymous nonce deleted, and in a second run overwrote, another customer's row selected by "
     "e-mail alone."),
    ("woo-cart-abandonment-recovery", "modules/cart-abandonment/classes/class-cartflows-ca-setting-functions.php", "fp",
     "The other nopriv endpoint (cartflows_skip_cart_tracking_gdpr) only sets the wcf_ca_skip_track_data "
     "cookie for the caller's own browser after check_ajax_referer; it writes no site state and reads no "
     "other user's data."),
    ("woo-cart-abandonment-recovery", "modules/cart-abandonment/classes/class-cartflows-ca-order-table.php", "fp",
     "Admin list-table SQL: the WHERE/ORDER parts are built from $wpdb->prepare() calls and an internal "
     "column allowlist, and the screen itself is behind the plugin's WooCommerce menu capability."),
    ("woo-cart-abandonment-recovery", "modules/cart-abandonment/classes/class-cartflows-ca-email-templates-table.php", "fp",
     "Same admin list-table pattern (prepared statements, admin-only screen)."),

    # ---------------- mailchimp-for-woocommerce (confirmed 1beff050c11a70ae) ------------
    ("mailchimp-for-woocommerce", "includes/class-mailchimp-woocommerce-service.php", None,
     "TRUE POSITIVE - the unserialize() pair at 893/897 is the tail of the confirmed cart-takeover flow "
     "(record 1beff050c11a70ae): handleCampaignTracking() loads a row addressed by md5(e-mail) and pushes "
     "it into the requester's WooCommerce session. NOTE the object-injection reading of these same lines "
     "was REJECTED: the 'cart' column is written only as maybe_serialize(WC()->cart->get_cart()), so no "
     "attacker-controlled byte stream reaches unserialize()."),
    ("mailchimp-for-woocommerce", "admin/", "fp",
     "Admin-only screen: the Mailchimp settings/log tabs are rendered under the plugin's own menu page "
     "(manage_options) and the flagged values are the plugin's stored options and its own log filenames, "
     "not request text."),
    ("mailchimp-for-woocommerce", "bootstrap.php", "fp",
     "bootstrap.php:1599 is mailchimp_hash_trim_lower()/option plumbing, not a query built from request "
     "data; 2264/2286 are inside mailchimp_set_cookie(), and PHP's setcookie() rejects CR/LF in both name "
     "and value, so no header can be split."),
    ("mailchimp-for-woocommerce", "includes/class-mailchimp-woocommerce-rest-api.php", "fp",
     "Prepared: $uid = mailchimp_hash_trim_lower($body['resource_id']) is passed through "
     "$wpdb->prepare(\"SELECT * FROM $table WHERE id = %s\", $uid); the table name is $wpdb->prefix "
     "concatenation, not request data."),
    ("mailchimp-for-woocommerce", "includes/class-mailchimp-woocommerce-newsletter.php", "fp",
     "The echoed value is the admin-configured newsletter checkbox label from the plugin's options, "
     "rendered on the WooCommerce checkout the admin themselves configured."),

    # ---------------- all-404-redirect-to-homepage (confirmed 001c800517feab20) ---------
    ("all-404-redirect-to-homepage", "all-404-redirect-to-homepage.php", None,
     "TRUE POSITIVE - registration side of the two unguarded AJAX actions confirmed as record "
     "001c800517feab20 (P404REDIRECT_HideMsg / P404REDIRECT_HideAlert, reproduced as a subscriber)."),

    # ---------------- cartflows -------------------------------------------------------
    ("cartflows", "modules/checkout/classes/class-cartflows-checkout-ajax.php", "fp",
     "Checkout endpoints are nopriv BY DESIGN (a store's checkout serves logged-out shoppers), and the "
     "upload path is gated the way protocol H-5 asks: check_ajax_referer('wcf-file-upload'), then an "
     "extension allowlist from Cartflows_Helper::get_allowed_file_extensions() intersected with the "
     "field's own restrictions, then wp_check_filetype_and_ext() with the result compared back against the "
     "claimed extension, then a size cap. The attacker does not control the stored extension."),
    ("cartflows", "admin-core/", "fp",
     "Admin debugger/log screens: the include/readfile targets are the plugin's own log filenames under "
     "its uploads directory, and the pages are behind the CartFlows admin menu capability."),
    ("cartflows", "admin-legacy-core/", "fp",
     "Same admin debugger/log code kept for the legacy admin; same capability gate."),
    ("cartflows", "modules/checkout/classes/class-cartflows-checkout-markup.php", "fp",
     "Template loading: the include path is built from the plugin's own template directory plus a slug "
     "from its post meta (set by an editor), not from the request."),
    ("cartflows", "modules/thankyou/classes/class-cartflows-thankyou-markup.php", "fp",
     "Same template-loading pattern for the thank-you page."),
    ("cartflows", "libraries/bsf-analytics/", "fp",
     "Vendored Brainstorm analytics library; the flagged call_user_func target is an internal event "
     "handler name from the library's own registry, and the whole library only runs for opted-in admins."),

    # ---------------- suremails ------------------------------------------------------
    ("suremails", "inc/lib/bsf-analytics/", "fp",
     "Same vendored Brainstorm analytics library as cartflows - internal callback registry, no request "
     "data reaches the callback name."),

    # ---------------- popup-builder ---------------------------------------------------
    ("popup-builder", "com/classes/Ajax.php", "fp",
     "Registration is the gate: every privileged action in Ajax::actions() is added INSIDE "
     "if (AdminHelper::userCanAccessTo()), and getPopupPostAllowedUserRoles() defaults to "
     "array('administrator') - so for a subscriber those wp_ajax_ actions are never registered and "
     "admin-ajax answers 0. The three nopriv actions that remain (sgpb_send_to_open_counter, "
     "sgpb_process_after_submission, sgpb_subscription_submission) are the public popup/subscribe forms; "
     "their SQL is $wpdb->prepare()d and their inputs go through sanitize_text_field/sanitize_email."),
    ("popup-builder", "com/classes/NotificationCenter.php", "fp",
     "Same registration gate (the notification-centre actions are added under the same "
     "userCanAccessTo() branch), and the handlers only toggle the plugin's own notice flags."),
    ("popup-builder", "com/classes/Actions.php", "fp",
     "Admin-side query built with $wpdb->prepare(); reachable only from the popup admin screens."),
    ("popup-builder", "com/libs/Table.php", "fp",
     "Internal list-table helper: the interpolated pieces are column names from the plugin's own schema "
     "map, values are prepared."),
    ("popup-builder", "com/classes/popups/SGPopup.php", "fp",
     "The include path is the plugin's own popup-type class file chosen from a fixed type map."),

    # ---------------- kadence-starter-templates ---------------------------------------
    ("kadence-starter-templates", "class-kadence-starter-templates.php", "fp",
     "All import actions call Helpers::verify_ajax_call(), which checks the nonce AND current_user_can; "
     "the one exception (kadence_starter_dismiss_notice) verifies "
     "check_ajax_referer('kadence-starter-ajax-verification') whose token is only printed on the plugin's "
     "own admin screen, so a subscriber cannot mint one for their own session (nonces are user-bound)."),
    ("kadence-starter-templates", "inc/class-helpers.php", "fp",
     "The wp_handle_upload() calls for content/widget/customizer/redux files sit inside the import flow "
     "that verify_ajax_call() has already gated to a capable, nonce-carrying admin."),
    ("kadence-starter-templates", "inc/class-import-export-option.php", "fp",
     "Same import/export flow behind verify_ajax_call(); the paths are built under the plugin's own "
     "uploads subdirectory."),

    # ---------------- userfeedback-lite -----------------------------------------------
    ("userfeedback-lite", "includes/admin/ajax.php", "fp",
     "Every one of these handlers calls check_ajax_referer('uf-admin-nonce'), and that token is only "
     "localised on UserFeedback's own admin screens, which a subscriber cannot load - so the token cannot "
     "be minted for a low-privilege session. Worth remembering though: "
     "userfeedback_ajax_vue_remove_wp_notice() does update_option( <fixed prefix> . $_POST['notice_id'], "
     "time() ), i.e. a prefix-constrained arbitrary option write, which would matter immediately if that "
     "nonce ever became obtainable by a lower role."),
    ("userfeedback-lite", "includes/admin/plugins.php", "fp",
     "Same uf-admin-nonce gate; the plugin install/activate helpers additionally run through "
     "current_user_can checks in the WordPress upgrader."),
    ("userfeedback-lite", "includes/helpers.php", "fp",
     "Helper reached only from the nonce-gated admin handlers above."),
    ("userfeedback-lite", "lite/includes/admin/class-userfeedback-connect.php", "fp",
     "The nopriv 'connect' endpoint is protected by a one-shot server-generated token: it requires "
     "hash_equals(get_option('userfeedback_connect_token'), $_REQUEST['oth']), deletes the option "
     "immediately so it cannot be replayed, and also refuses to install when the stored license key is "
     "empty. The token is created only when an administrator starts the upgrade flow."),

    # ---------------- yaymail ----------------------------------------------------------
    ("yaymail", "src/Ajax.php", "fp",
     "G-2 decided by where the nonce is minted: every handler checks "
     "wp_verify_nonce($_POST['nonce'], 'yaymail_frontend_nonce'), and despite the name that token is "
     "created in Engine/Backend/SettingsPage::localize_js_vars(), which only runs from "
     "admin_enqueue_scripts when $hook_suffix matches YayMail's own settings page. A subscriber cannot "
     "load that screen, and WordPress nonces are per-user, so they cannot obtain a usable token. The "
     "heavier handlers (install_yaysmtp) additionally require install_plugins/activate_plugins."),
    ("yaymail", "src/Notices/Ajax.php", "fp",
     "Same yaymail_frontend_nonce gate; the handlers only dismiss the plugin's own admin notices."),
    ("yaymail", "vendor-prefixed/src/License/EDD_SL_Plugin_Updater.php", "fp",
     "Vendored EDD software-licensing updater: the request URL is the vendor's store URL passed in by the "
     "plugin, and the unserialize() operates on the response of that fixed endpoint during an "
     "admin-triggered update check."),

    # ---------------- essential-blocks -------------------------------------------------
    ("essential-blocks", "includes/Integrations/Form.php", "fp",
     "The unserialize() calls all operate on columns of the plugin's own eb_form_settings row "
     "($settings->settings / ->fields / ->form_options), which are written by an editor building the form "
     "in the block editor - not by the submitting visitor. The visitor-controlled part ($fields) is "
     "sanitised separately and never reaches unserialize()."),

    # ---------------- persian-woocommerce ----------------------------------------------
    ("persian-woocommerce", "include/class-translate.php", "fp",
     "The flagged query interpolates $wpdb->prefix and a table constant, with the request-derived value "
     "passed through $wpdb->prepare(); the entry point around it is an admin-side translation screen."),
    ("persian-woocommerce", "include/class-notice.php", "fp",
     "Admin-notice dismissal that writes only the current user's own user-meta flag - no cross-user "
     "boundary is crossed."),

    # ---------------- qi-addons-for-elementor ------------------------------------------
    ("qi-addons-for-elementor", "inc/admin/inc/admin-notice/class-qiaddonsforelementor-admin-notice.php", "fp",
     "A2 hardcoded destination: the wp_remote_get target is the vendor's own notice feed URL constant, "
     "with no request-controlled component; the surrounding notice handler is admin-side."),

    # ---------------- site-mailer -------------------------------------------------------
    ("site-mailer", "modules/core/components/pointers.php", "fp",
     "Admin pointer dismissal writing the caller's own user meta; no site option and no other user's data."),

    # ---------------- header-footer -----------------------------------------------------
    ("header-footer", "admin/admin.php", "fp",
     "Admin settings screen echo of the plugin's own stored header/footer snippets, which an "
     "administrator authored (unfiltered_html territory), on a page behind manage_options."),

    # ---------------- wp-slimstat --------------------------------------------------------
    ("wp-slimstat", "admin/index.php", "fp",
     "Column name is allowlisted before use: the handler returns 'Invalid column' unless "
     "in_array($dimension, $allowed_columns, true), then still runs esc_sql() on it, and every value in "
     "the WHERE/ORDER parts goes through $wpdb->prepare()."),
    ("wp-slimstat", "admin/view/right-now.php", "fp",
     "Admin analytics view: the rendered values come from the plugin's own stats tables and the screen is "
     "behind the SlimStat capability, so this is the auth-gated reflected case protocol F treats as "
     "non-submittable."),
]


def rule_for(target, file):
    for plugin, prefix, kind, reason in [(r[0], r[1], r[2], r[3]) for r in RULES]:
        if target == plugin and file.replace("\\", "/").startswith(prefix.replace("\\", "/")):
            return kind, reason
    return "missing", None


def main():
    kept = fp = miss = 0
    for line in UNREAD.read_text(encoding="utf-8").splitlines():
        parts = [p for p in line.split("|") if p.strip()]
        if len(parts) < 3:
            continue
        target = parts[0].strip()
        loc = parts[1].strip()
        m = re.match(r"^(.*):(\d+)$", loc)
        if not m:
            continue
        file, lineno = m.group(1), int(m.group(2))
        kind, reason = rule_for(target, file)
        if kind == "missing":
            print("  [no rule]", target, file, lineno)
            miss += 1
            continue
        if kind is None:
            match = None
            for e in kb.load_findings():
                if (e.get("target") == target and e.get("file") == file
                        and int(e.get("line", -1)) == lineno):
                    match = e
                    break
            if not match:
                print("  [keep:not_found]", target, file, lineno)
                miss += 1
                continue
            p = kb.FINDINGS_DIR / f"{match['id']}.json"
            rec = json.loads(p.read_text(encoding="utf-8"))
            rec["manual_review"] = reason
            rec.setdefault("history", []).append(
                {"at": kb._now(), "engine": "manual", "verdict": "true_positive_folded", "evidence": reason})
            p.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
            kept += 1
        else:
            st = kb.mark_manual_fp(target, file, lineno, reason)
            if st == "moved":
                fp += 1
            else:
                print("  [fp:not_found]", target, file, lineno)
                miss += 1
    print(f"kept(true-positive, folded)={kept}  manual_fp={fp}  unresolved={miss}")


if __name__ == "__main__":
    main()

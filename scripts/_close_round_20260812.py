#!/usr/bin/env python3
"""Close 20260812 round (band 10k-100k, seed 20260812).

Zero dynamically-confirmed findings. All 126 engine candidates across 20 targets
were read to conclusion (engine-1 manual review) this session and are false
positives for the per-(target,class) reason below. Reasons are the manual verdicts
recorded this session. Every write path traced to an admin cap+nonce gate, an
upload temp path (not attacker-controlled), a whitelist/scalar the axis missed,
or intended-by-design functionality.
"""
import sys
sys.path.insert(0, "scripts")
from rt import kb

SLUGS = set(open("scripts/_slugs_band10k100k_20260812.txt").read().split())

REASON = {
 # ── rate-my-post 4.5.2 ────────────────────────────────────────────────
 ("rate-my-post","lfi"): "class-rmp-data-import-export.php:237 file_get_contents($file['tmp_name']) reads the PHP upload temp path, not an attacker-chosen path; reachable only via handle_import_upload()->import_settings() which first calls verify_permissions()=current_user_can('manage_options') + verify_nonce('rmp_data_action'). No LFI. FP.",
 ("rate-my-post","php_object_injection"): "axis POI on maybe_unserialize of numeric meta stores (rmp_vote_count / rmp_rating_val_sum via save_vote_count/save_rating which write absint()'d integers) and Shogun.php plugin-info transient. No path stores an attacker-supplied serialized object. FP.",
 ("rate-my-post","xss"): "All 65 rows are admin templates (menu-options/menu-customize/menu-security) echoing rmp_options/rmp_customize_strings/rmp_security. Those options are written only by options_update/customization_update/security_update, each gated by is_administrator()=current_user_can('manage_options') + wp_verify_nonce('rmp_admin_save'). Admin self-XSS only, no low-priv/unauth write path. FP.",
 ("rate-my-post","broken_access_control"): "process_feedback (nopriv) is nonce-checked (has_valid_nonce) and stores sanitize_text_field($_POST['feedback']) into post meta; feedback display is length/absint bounded. Public-by-design rating feedback, no sensitive sink. FP.",

 # ── ssl-zen 4.7.42 ────────────────────────────────────────────────────
 ("ssl-zen","options_write"): "handleStep1()/handleSettings()/stackpathStep4 update_option calls all dispatch from admin_init->settings(), each branch gated by a plugin-specific wp_verify_nonce ('ssl_zen_settings','ssl_zen_activate_ssl', etc.) whose nonces are minted only on the manage_options-gated settings page. Admin-only settings save. FP.",
 ("ssl-zen","php_object_injection"): "axis POI on maybe_unserialize of plugin's own option/transient stores (cert data, cloudflare/cpanel config) written by the admin settings flow; no attacker-supplied serialized input reaches unserialize. FP.",
 ("ssl-zen","lfi"): "class.ssl_zen_admin.php:496/2089 file reads are on cert/log paths derived from plugin constants + admin-set base domain, reachable only behind ssl_zen_install_certificate / _sslzen_dl nonces + current_user_can('manage_options'). No attacker-controlled path. FP.",
 ("ssl-zen","xss"): "templates/settings.php echoes plugin option values on the manage_options-gated admin settings page; values are written behind the ssl_zen_settings nonce. Admin self-XSS only. FP.",

 # ── contact-forms-anti-spam (Maspik) 2.9.2 ────────────────────────────
 ("contact-forms-anti-spam","sql_injection"): "functions.php:3698 ORDER BY $sort_col $sort_dir: $sort_col is mapped through the $allowed_sort_cols whitelist (defaults to 'id'), $sort_dir is normalized to exactly 'ASC'|'DESC' via ($raw==='ASC')?'ASC':'DESC'. The axis missed the ternary/whitelist. No injectable value. FP.",
 ("contact-forms-anti-spam","sqli"): "Duplicate class label for functions.php:3698. Same whitelist/normalization on $sort_col/$sort_dir; not injectable. FP.",
 ("contact-forms-anti-spam","ssrf"): "functions.php:281 (and cfas_refresh_api ~1222) are authenticated and target a hardcoded vendor API host, not a user-controlled URL. FP.",
 ("contact-forms-anti-spam","lfi"): "functions.php:1850 file_get_contents($uploaded_file['tmp_name']) in Maspik_import_settings() reads the PHP upload temp path (size-bounded) on the admin settings-import screen; not an attacker-chosen path. FP.",
 ("contact-forms-anti-spam","php_object_injection"): "spamcounter (621, integer), maspik_spam_key (2479, generated key), maspik_run_once (admin:35, flag) are scalar update_option writes; the plugin has no unserialize/maybe_unserialize of attacker input. FP.",
 ("contact-forms-anti-spam","broken_access_control"): "maspik_dismiss_pointer (authed AJAX, check_ajax_referer('maspik_dismiss_pointer_nonce')) only marks a WP admin UI pointer dismissed for the current user. A-type BAC: login-gated, no sensitive sink, trivial impact. FP.",
 ("contact-forms-anti-spam","xss"): "maspik-admin-display.php:2934 echoes on the manage_options admin settings page; needs_review with class sanitizer on the path, no low-priv write. FP.",

 # ── saphali-woocommerce-lite 2.0.1 ────────────────────────────────────
 ("saphali-woocommerce-lite","xss"): "admin-page-block.php:175-177 only COMPARE $_GET['tab'] (==1/==2) and echo the literal string 'class=\"current\"' -- the tab value itself is never emitted. admin-page.php:89-91 are on the manage_woocommerce-gated settings page. No reflected/stored value reaches output. FP.",
 ("saphali-woocommerce-lite","lfi"): "admin-page.php:595 / admin-page-block.php:392 include_once(SAPHALI_PLUGIN_DIR_PATH.'go_pro.php'|'count-column.php') use hardcoded filenames selected by a compared $_GET['tab'] branch; no path segment is attacker-controlled and the page is manage_woocommerce-gated. FP.",
 ("saphali-woocommerce-lite","options_write"): "count-column.php update_option runs inside the manage_woocommerce settings page after check_admin_referer('saphali_fields_nonce'); fixed option name. FP.",

 # ── siteleads 1.2.0 ───────────────────────────────────────────────────
 ("siteleads","php_object_injection"): "The plugin contains no unserialize/maybe_unserialize of attacker input; POI axis rows are $wpdb->insert / update_option of scalar analytics values (sanitize_text_field/esc_url_raw'd). FP.",
 ("siteleads","broken_access_control"): "get_widget_clicks/get_click_rate are wp_ajax_ (authed, no nopriv), gated by check_ajax_referer('events_nonce') whose nonce is localized only on the manage_options analytics page; they return aggregate click counts only. delete_widget adds current_user_can('manage_options'); REST set-ai-api-key has permission_callback=manage_options; nopriv track_event nonce-checked + all fields sanitized + $wpdb->insert. No low-priv reach to a sensitive sink. FP.",

 # ── checkout-fees-for-woocommerce 3.2.1 ───────────────────────────────
 ("checkout-fees-for-woocommerce","options_write"): "class-api-settings.php:198 (reset section) writes defaults via the REST API whose permission_callback -> class-api-base.php check_permission()=current_user_can('manage_woocommerce'). plugin-tracking.php:233 writes _allow_tracking='yes'|'no' only after wp_verify_nonce(tracker_nonce). Both admin-gated, fixed values. FP.",
 ("checkout-fees-for-woocommerce","php_object_injection"): "plugin-tracking.php:233 is an update_option of the literal 'yes'/'no'; no unserialize of attacker input in the tracking component. FP.",

 # ── daggerhart-openid-connect-generic 3.11.3 ──────────────────────────
 ("daggerhart-openid-connect-generic","broken_access_control"): "wp_ajax(_nopriv)_openid-connect-authorize -> authentication_request_callback is the OIDC redirect endpoint and is unauth by design; it validates the auth request, checks state, exchanges the code for a token server-side, then runs validate_token_response()/validate_id_token_claim() before create_new_user(). The token cannot be forged without the IDP. Intended, token-validated. FP.",
 ("daggerhart-openid-connect-generic","open_redirect"): "get_redirect_to() reads $_REQUEST['redirect_to'] via esc_url_raw, but the login-URL builder wraps it with wp_validate_redirect($atts['redirect_to'], home_url()); error paths wp_redirect to a fixed wp_login_url(). No open redirect to an arbitrary external host. FP.",
 ("daggerhart-openid-connect-generic","php_object_injection"): "The plugin performs no unserialize/maybe_unserialize of attacker input; state/token data is JSON. FP.",

 # ── woocommerce-conversion-tracking 2.1.5 ─────────────────────────────
 ("woocommerce-conversion-tracking","xss"): "integration.php:212/216/280 echo the conversion/tracking snippet from get_option('cart'|'checkout') and per-product _wc_conv_track meta unescaped ON PURPOSE -- the plugin's function is to let an admin/shop-manager inject GA/Pixel JS. Those values are written only on the manage_woocommerce settings page / product editor (edit_products). No low-priv or unauth write path; equivalent to a custom-JS feature. FP.",

 # ── wps-menu-exporter 1.3.7.2 ─────────────────────────────────────────
 ("wps-menu-exporter","sql_injection"): "classes/plugin.php:85 $post_ids are integer post IDs read from {$wpdb->posts} via a prepared query ('nav_menu_item'); they are DB-sourced integers, not attacker text, and the export is the admin-only export.php flow. Not injectable. FP.",
}

def main():
    closed, skipped, missing = 0, [], []
    for e in list(kb.load_findings()):
        if e.get("target") not in SLUGS:
            continue
        if str(e.get("status","")).lower() != "candidate":
            continue
        key = (e.get("target"), e.get("vuln_class"))
        reason = REASON.get(key)
        if not reason:
            skipped.append(key)
            continue
        r = kb.mark_manual_fp(e.get("target"), e.get("file"), int(e.get("line", -1)), reason)
        if r in ("moved", "ok", "recorded", True) or (isinstance(r, str) and r not in ("not_found","refused_confirmed")):
            closed += 1
        else:
            missing.append((e.get("id"), e.get("file"), e.get("line"), r))
    print("closed:", closed)
    if skipped:
        from collections import Counter
        print("NO-REASON (left open):", Counter(skipped))
    if missing:
        print("mark issues:", missing[:10])

if __name__ == "__main__":
    main()

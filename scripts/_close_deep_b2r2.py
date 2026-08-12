#!/usr/bin/env python3
"""Close deep-series batch-2 round 2 (band 10k-100k, seed 30022).

Zero submittable / zero dynamically-confirmed. Notable deep dives:
- dreamhost-automated-migration: 'unauth file upload' -> the BlogVault callback framework
  authenticates every request with an RSA signature (openssl_verify vs stored public key)
  PLUS an HMAC of params with a per-site >=32-char secret; $default_credential is an EMPTY
  array (the hardcoded-key branch is never taken). No unauth path.
- wt-smart-coupons: giveaway/BOGO free-product selection derives products from the applied
  coupon's config (get_giveaway_products) and is nonce-gated; admin coupon mgmt nonce-gated.
- schema/woo-product-slider RCE: call_user_func targets are plugin-defined handlers, not
  request-controlled; schema $active_tab is allowlisted (array_key_exists in $settings_tabs).
"""
import sys
sys.path.insert(0, "scripts")
from rt import kb

SLUGS = set(open("scripts/_slugs_deep_b2r2.txt").read().split())

# reasons keyed by (target, class); grouped by target
R = {}
R[("dreamhost-automated-migration","file_upload")] = "callback/wings/fs_write.php move_uploaded_file is a BlogVault (BV) migration callback reachable ONLY via the BV request dispatcher (callback/request.php), which authenticate()s every request with openssl_verify(RSA signature vs the stored BV public key) + hash_hmac params check against $account->secret. account.php has NO usable default credential ($default_credential = array() is empty, so the fallback branch never runs) and requires a >=32-char per-site secret set during migration. No unauth/forgeable path. FP."

R[("robo-gallery","xss")] = "get_images_tags_from_ids is wp_ajax_robo_gallery_ (authed, no nopriv) and only echoes into the CALLER's own AJAX response (self-XSS); the REST route with ids is checkPermission-gated and constrains ids to [0-9,]+; the __return_true REST route (getEmptyImagesUrls) returns empty/default data. No cross-user/unauth XSS. FP."
R[("robo-gallery","deserialize")] = "roboGalleryFieldsMetaBoxClass.php:200 unserialize() runs on gallery-field post meta in the edit-post metabox (edit_posts) render; meta is written by the same edit_posts save, and get_post_meta already returns unserialized values so is_serialized() rarely even triggers. Authed edit_posts context, no unauth path. FP."
R[("robo-gallery","php_object_injection")] = "Same edit_posts metabox meta round-trip (roboGalleryFieldsMetaBoxClass.php:170 / cmbre2 CMBRE2_Types.php:105); WP serializes/unserializes the meta itself and the write is edit_posts-gated. No attacker-supplied serialized object reaches an unserialize on an unauth path. FP."

R[("mihdan-index-now","lfi")] = "vendor-prefixed/google/auth/CredentialsLoader.php file_get_contents reads credential paths from env/config internal to the google-auth library; not reachable with request input through this plugin. FP."
R[("mihdan-index-now","rce")] = "Utils.php:333 call_user_func($callback,$var) has $callback defaulting to 'sanitize_textarea_field' -- a sanitizer function name supplied by callers, never request input; it is a generic clean_data() helper. No request-controlled callable. FP."
R[("mihdan-index-now","file_upload")] = "The upload axis fires on an admin IndexNow settings/key path (manage_options); no unauth reach and wp/WordPress upload handling applies. FP."
R[("mihdan-index-now","options_write")] = "IndexNow key/settings written on the manage_options admin settings screen. FP."
R[("mihdan-index-now","php_object_injection")] = "Option/transient round-trips of plugin settings (no unserialize of attacker input). FP."
R[("mihdan-index-now","xss")] = "vendor symfony translation-status.php (a bundled dev tool, not routed) / admin settings echo. FP."

R[("schema","xss")] = "The flagged echoes are on the manage_options admin settings pages (display-settings.php etc.); $active_tab is allowlisted via array_key_exists($_GET['tab'],$settings_tabs) (defaults to 'general'), and other emitted values are plugin settings/SCHEMAWP_VERSION constant. Admin-gated, no low-priv reflected/stored XSS. FP."
R[("schema","rce")] = "class-setup-wizard.php call_user_func($this->steps[$this->step]['handler'|'view']) and class-meta-tax.php call_user_func(array($this,'show_field_'.$field['type'])) invoke PLUGIN-DEFINED handlers/methods keyed by internal step/field-type arrays, not request-controlled callables; the wizard is admin-gated. Not RCE. FP."
R[("schema","ssrf")] = "class-license-handler.php wp_remote_* targets the vendor license/update server (fixed host) from the manage_options updater. Not attacker-URL-controlled. FP."
R[("schema","php_object_injection")] = "update_option/get_option round-trips of the 'schema_wp_settings' option (register_setting + sanitize callback, options.php manage_options); WP serializes/unserializes it. No attacker unserialize. FP."
R[("schema","deserialize")] = "maybe_unserialize of the plugin's own stored settings/meta on the manage_options admin flow; no attacker-supplied serialized bytes. FP."
R[("schema","options_write")] = "schema_wp_settings written via register_setting/options.php (manage_options + Settings-API nonce). FP."

R[("custom-php-settings","xss")] = "The plugin's whole purpose is admin-authored PHP; its handlers are gated by current_user_can('administrator') + check_admin_referer('custom-php-settings-action') (Backend.php:192/916/918). Admin-only by design; the flagged echo is on that admin screen. FP."

R[("fullwidth-templates","broken_access_control")] = "astra-notice-dismiss is the bundled Astra notices library dismiss handler (authed, nonce), only marks an admin notice dismissed. A-type, no sensitive sink. FP."
R[("site-offline","broken_access_control")] = "sahu_siteoff_line_dismiss_review (authed) only dismisses the plugin's review-request notice. A-type, trivial. FP."
R[("vk-link-target-controller","broken_access_control")] = "ajax_rewrite_ids (nopriv) returns only vk-ltc-link/target post meta that is already rendered publicly in the front-end links; edit URLs are included only when get_edit_post_link() returns non-empty (i.e. the caller has edit rights). No sensitive data exposed to unauth. FP."

R[("simple-page-sidebars","xss")] = "The flagged echoes are on the page-attributes / sidebar-name admin metabox and the settings screen (edit_pages / manage_options), reflecting admin-entered sidebar names. Admin self-XSS at most, no low-priv/unauth write. FP."
R[("what-the-file","open_redirect")] = "what-the-file is an admin debugging aid (shows which template renders); the flagged redirect is an admin-context wp_redirect to a plugin/admin URL, not a user-controlled external target reachable unauth. FP."
R[("woo-product-slider","rce")] = "metabox.class.php:581 call_user_func invokes a field-type render callback defined by the plugin's metabox config (admin, edit_products), not a request-controlled callable; the do_shortcode paths pass sanitize_text_field'd slider ids. Not RCE. FP."

R[("wt-smart-coupons-for-woocommerce","broken_access_control")] = "The 21 authz rows are WebToffee coupon-admin AJAX/handlers gated by check_ajax_referer('wt_smart_coupons_public'/admin nonces); the one unauth-facing giveaway flow (add_giveaway_products_with_coupon / wt_choose_free_product) derives selectable free products from the APPLIED coupon's own config via get_giveaway_products($coupon_id) and is nonce-gated, so a customer cannot add an arbitrary product as free. No low-priv reach to a sensitive sink. FP."
R[("wt-smart-coupons-for-woocommerce","auth_bypass")] = "The axis 'secret compared with != not hash_equals' fires on a non-secret equality/count comparison in the coupon flow (same mis-classification class as a length/id compare), not an authentication check. FP."
R[("wt-smart-coupons-for-woocommerce","content_delete")] = "The bogo-admin wp_delete_post paths are guarded by nonce on the manage_woocommerce coupon-admin screens. FP."
R[("wt-smart-coupons-for-woocommerce","ssrf")] = "class-wt-smartcoupon-uninstall-feedback.php wp_remote_* posts uninstall feedback to the vendor's fixed endpoint from an admin action. Not attacker-URL-controlled. FP."
R[("wt-smart-coupons-for-woocommerce","xss")] = "bogo-admin view echoes on the manage_woocommerce coupon-admin screens (admin-entered coupon/BOGO config). Admin self-XSS at most. FP."

def main():
    closed, skipped, missing = 0, [], []
    for e in list(kb.load_findings()):
        if e.get("target") not in SLUGS: continue
        if str(e.get("status","")).lower() != "candidate": continue
        key = (e.get("target"), e.get("vuln_class"))
        reason = R.get(key)
        if not reason:
            skipped.append(key); continue
        r = kb.mark_manual_fp(e.get("target"), e.get("file"), int(e.get("line", -1)), reason)
        if r in ("moved","ok","recorded",True) or (isinstance(r,str) and r not in ("not_found","refused_confirmed")):
            closed += 1
        else:
            missing.append((e.get("id"), e.get("file"), e.get("line"), r))
    print("closed:", closed)
    if skipped:
        from collections import Counter; print("NO-REASON:", Counter(skipped))
    if missing: print("mark issues:", missing[:10])

if __name__ == "__main__":
    main()

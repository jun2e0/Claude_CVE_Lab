# car-rental-manager v1.4.0 — CLEAN (hardened negative sample; scanner over-flagged)
Highest surface (authz=6,xss=3,unauth_critical=1,66 entry,8 NO-GUARD) but ALL resolve to guards.
8 nopriv AJAX all nonce+sanitized, no reachable sink:
 - mpcrbm_add_to_cart: price RECOMPUTED server-side (calculate_multi_location_price), client total only echoed (no price manip)
 - mpcrbm_review_save: nonce+sanitize; edit/delete NOT nopriv, gate mpcrbm_user_can_manage_review (refuses guest/non-owner)
 - Transport_Search set: nonce + templates esc_*; redirect uses is_valid_page_slug (no open redirect)
 - ajax_get_branch_info: only business name/address/phone/hours (public), no PII
Admin AJAX all check_ajax_referer + current_user_can(manage_options|edit_post,$id|install_plugins). Per-post edit_post,$id (no contributor privesc).
SQLi NEG: raw get_results in Branch_Manager:570/Function:84,143 all $wpdb->prepare. POI NEG: safe_maybe_unserialize allowed_classes=false.
File/SSRF NEG: Woo_Installer file_put_contents/wp_remote_get hardcoded downloads.wordpress.org/woocommerce.zip, install_plugins gated.
Low (A-type, OUT): Quick_Setup :131 finish/active_woo/install_woo branches update_option w/o nonce BUT page manage_options -> admin-only CSRF, trivial impact.

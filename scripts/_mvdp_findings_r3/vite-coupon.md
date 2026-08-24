# vite-coupon v2.0.0 — real SQLi but ADMIN-gated -> OUT of mVDP (no boundary crossed)
## Finding 1: SQLi in get-products via src_by (ADMIN activate_plugins)
 modules/class-vite-coupon-plugin.php:306 get_products, ajax vite-coupon_get-products (no nopriv).
 Gate = add_ajax_action -> check_user_access -> current_user_can('activate_plugins') + appsbd nonce -> ADMIN only.
 src_by = AppInput::post_value (raw, class-appinput.php:93) -> Coupon_Product_Query::get_query_sql: string vals only
 sanitize_text_field (keeps ') interpolated into LIKE '%{$val}%' (:368/:302), meta_value='{$val}' (:308/:373), slug='$slug' (:261). No prepare.
 -> real UNION/boolean SQLi BUT admin-only (already has DB access) -> Patchstack/WF reject, no privilege boundary. OUT.
## Finding 2 (hardening): vite-coupon.php:31 set_development_mode(true) shipped -> app_check_ajax_referer returns true
 when request has non-empty appsbd_dev header -> nonce bypass. BUT still activate_plugins-gated + cross-site can't set custom header. Dev-artifact note only.
## Finding 3 FP: load_coupon_by_code (class-vite-coupon.php:653) -> new WC_Coupon($code) -> WC core prepared. Not injectable.
No wp_ajax_nopriv/REST/shortcode in own code; add_ajax_no_priv_action never called. Every handler behind activate_plugins -> no low-priv/unauth in-scope finding.

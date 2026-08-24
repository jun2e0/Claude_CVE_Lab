# r3 small plugins reviewed by main agent (subagents failed on session limit) — ALL CLEAN
## newest-replies-first-in-bbpress v1.0.4 — CLEAN
 15 LOC, 1 file. Only add_filter('bbp_before_has_replies_parse_args') setting order=DESC. No superglobals/sink/handler. Zero surface.
## widget-alias v1.7.3 — CLEAN
 Shortcodes [wa]/[widget_alias] render an EXISTING registered widget (alias-widget-id); title override rides on the
 target widget's own escaping (widget_display_callback filter). form()/update() are admin widget config (edit_theme_options).
 form():158/165 echo $instance['title']/$select in ADMIN form (admin-set data). No $wpdb/unserialize/missing-authz.
## custom-post-type-parents v1.1.3 — CLEAN
 680 LOC, 2 files. No wp_ajax/rest/admin_post/shortcode, NO $_GET/$_POST/$_REQUEST, no $wpdb/unserialize/eval/file/wp_remote. Pure CPT registration.
## product-percentage-coupon-woo v1.3 — CLEAN
 $_POST reads all in woocommerce_process_product_meta / save_product_variation (WC admin product-save, cap edit_product,
 wc_clean'd, stored as numeric % meta). Discount applied via woocommerce_coupon_get_discount_amount filter from STORED meta
 (not client %) -> no price manipulation. No $wpdb SQLi, no unserialize/eval/file/SSRF.

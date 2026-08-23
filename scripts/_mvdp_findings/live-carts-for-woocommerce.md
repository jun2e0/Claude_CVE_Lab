# live-carts-for-woocommerce v1.3.1 — CLEAN
Full read 9 files. All privileged actions manage_woocommerce + check_admin_referer.
- IDOR (hunted): NEG. No request-cart_id->contents endpoint outside admin gate; ids random_int(1,0xFFFFFFFF).
- XSS xss=1: FP. Unauth-stored last_url/ip_address BUT rendered with esc_url/esc_html (admin-list 278/301, admin-page 545/597). main:146 phpcs-ignore is escaped internally.
- SQLi: NEG all $wpdb->prepare; dynamic $filterSql uses placeholders+params array.
- POI: NEG maybe_unserialize on usermeta (DB), not request.
- RCE/file: NEG getDebugLogPath strips / and \; no eval/system on input.
- SSRF: NEG no wp_remote/curl on request URL.
- REST stats route: WC GenericStatsController perm (view_woocommerce_reports), aggregate-only, not IDOR.

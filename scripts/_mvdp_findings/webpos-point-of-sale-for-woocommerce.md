# webpos-point-of-sale-for-woocommerce v1.2.0 — CANDIDATE (SQLi x2, shop_manager/CSRF)
Scanner scored 0.0 but subagent found real SQLi (0!=safe).
## #1 SQLi viwebpos_cashier on wc-orders admin (HIGH)
 includes/admin/orders.php:104 add_orders_query() + :133 posts_where():
  where .= " AND (... meta_value = '{$viwebpos_cashier}')" ; taint = sanitize_text_field($_GET['viwebpos_cashier'])
  (:100/:126) — sanitize_text_field does NOT escape quotes -> break out of '...'.
 Hooked woocommerce_orders_table_query_clauses (HPOS) + posts_where (orders.php:22-23).
 Auth: edit_shop_orders/manage_woocommerce (shop_manager+). CSRF: nonce guard is
  `if(isset($_REQUEST['viwebpos_admin_nonce']) && !wp_verify_nonce()) return;` (:89-91/:120-122)
  -> OMIT param = guard skipped -> GET CSRF against logged-in shop_manager.
 URL: admin.php?page=wc-orders&viwebpos_is_pos=yes&viwebpos_cashier=<PAYLOAD>
## #2 SQLi transactions list table s/cashier (HIGH)
 class-transactions-list-table.php:194/197 where[] LIKE '%{$search_key}%' / cashier_id='{$cashier}';
  imploded -> class-transaction-table.php:83-85 raw WHERE (only limit/offset prepared). count_records too.
 taint sanitize_text_field($_REQUEST['s'/'cashier']) :188-189. Auth manage_woocommerce (transactions.php:13-22).
  Same skip-when-absent nonce :170. URL: admin.php?page=viwebpos-transactions&cashier=' UNION SELECT ...-- -
## #3 IDOR customer PII enum (cashier, low-med): customers.php:58-88 viwebpos_customer_search_data loops
  get_customer_data on any $_POST['user_ids'] -> username/email/phone/billing+shipping for any user id incl admin.
  viwebpos_get_customers_data customers.php:17 no check_ajax_referer (CSRF, low).
## Systemic: isset($nonce)&&!wp_verify_nonce() no-op guard across all admin handlers -> CSRF-to-SQLi.
## Cleared: cashier search esc_like+prepare; create_order intended POS; create_customer role forced customer; no unserialize/eval/SSRF/upload.
STATUS: hold for dynamic confirm #1/#2. Privilege floor shop_manager (venue call needed).

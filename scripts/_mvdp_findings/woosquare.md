# woosquare v4.7.5 — CANDIDATE (B-type BAC, medium-low)
## Candidate 1: missing-authz wp_ajax_ sync handlers (subscriber-reachable)
Registered wp_ajax_* (no nopriv) class-woosquare-plus.php:268-282; bodies lack nonce+current_user_can,
 only check_sync_start_conditions (token-exists check, NOT auth) admin/modules/product-sync/_inc/admin/ajax.php:19-34.
 => any logged-in subscriber can call:
 - get_non_sync_square_data ajax.php:969 -> echoes ENTIRE merchant Square catalog JSON (info disclosure, top impact)
 - start_manual_woo_to_square_sync :561 / start_manual_square_to_woo_sync :1221 -> update_option woo_square_running_sync
 - terminate_manual_woo_sync :941 / terminate_manual_square_sync :2202 -> abort admin's running sync (DoS)
Contrast gated siblings: sync_woo_product_to_square :735, update_square_to_woo_action :2125 (nonce+manage_woocommerce).
Impact: unauth read merchant catalog + sync-state DoS. Requires configured Square token (normal). Confidence high on missing guard; severity medium-low. mVDP IN (measurable data read + availability).
## FPs (huge scanner flags all cleared): poi=77 all unserialize on DB/postmeta not request; SQLi prepared/(int);
  xss=19 esc_html+nonce; ssrf=1/upload=1 hardcoded squareup hosts, no $_FILES. nopriv payment handlers
  square-pay-nonce CSRF-only, price server-side (no manip). get_saved_token_card_id ownership-checked (no IDOR).
  Webhook square_stock_sync_handler unsigned but prepared SQL + stock-only (low). Admin handlers nonce-gated.
STATUS: hold for dynamic confirmation (get_non_sync_square_data subscriber->catalog JSON).

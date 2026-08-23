# site-suggest v1.3.9 — CLEAN/OUT (admin site-audit dashboard)
No wp_ajax_nopriv/REST/shortcode. 24 AJAX all wp_ajax_* admin.
Closest bug = 404-monitor UNAUTH stored XSS: redirect_handler template_redirect (:624), HTTP_HOST+REQUEST_URI
 -> sanitize_text_field (keeps '/) -> stored in option (:653). BUT every admin render is echo wp_kses($x,true)
 = post-context kses -> strips onmouse*/event attrs. Not exploitable (fragile: one raw echo would flip it). Vendor note.
A-type: spam_comments(:1569)/delete_trash(:1616) no nonce but delegate to is_valid_request(current_user_can administrator)
 -> admin-only CSRF (destructive). CSV import :1208 sanitize_text_field keeps ../ but admin+nonce, CSV-only read.
Cleared: SQLi (get_attch_id prepare+esc_like), POI (json_decode not unserialize; maybe_unserialize on DB opt),
 SSRF (all wp_remote to internal/hardcoded sitesuggest.io/api.wordpress.org), robots writer admin+nonce non-exec.

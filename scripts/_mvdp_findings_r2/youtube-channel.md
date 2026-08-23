# youtube-channel (My YouTube Channel) v3.25.2 — CLEAN (hardened)
SSRF (flagged priority) NEG: fetch_youtube_feed host hardcoded googleapis.com; download_image host hardcoded
 img.youtube.com; video_id ytc_sanitize_api_key ([A-Za-z0-9 _-]), quality whitelist. No path traversal/arb write.
AJAX ytc_clear_all_cache: current_user_can('activate_plugins')+wp_verify_nonce, $wpdb->prepare. Settings manage_options+core nonce+sanitize_options.
Shortcode [ytc]: 40 atts sanitized, output wp_kses tight allowlist, API title/desc esc_html. Widget edit_theme_options+esc.
Theoretical only: HTTP_HOST->sanitize_url->wp_json_encode in inline script (iframe2 mode), no practical breakout. Not submittable.

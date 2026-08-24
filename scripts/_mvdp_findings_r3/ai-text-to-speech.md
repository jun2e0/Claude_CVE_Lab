# ai-text-to-speech v3.2.0 — CLEAN (own code ~10 files; 64k LOC is Freemius SDK)
NO-GUARD flag FP: options.php:1741 ai_tts_admin_init only register_setting -> core options.php (manage_options+nonce).
All own AJAX guarded: generate_tts (generate.php:11, edit_posts+nonce+edit_post), set_tts_file (attach.php:9), delete_tts (delete.php:9) same. No nopriv/rest/__return_true.
SSRF neg: TTS host hardcoded api.openai.com (generate.php:186), voice allowlisted; twitter oEmbed fixed host.
File write neg: server-gen filename post-{id}-{pw}.mp3 fixed dir/.mp3 (save.php:65). File delete realpath-confined (delete.php:52).
SQLi neg (WP_Query, orderby/s sanitize_key/usort). RCE/POI neg. Stored XSS neg (file_url esc_url_raw + output esc_url/esc_attr).
Low (A-type, out): meta-box.php:296 filesize(str_replace(content_url,...,$file_url)) -> authed self-scoped file existence/size oracle (needs edit_post), no content read.

# simple-draft-list v2.6.5 — CLEAN
Draft TITLE listing via [drafts] shortcode is the plugin's documented purpose (by-design, opt-out via
 !-prefix / draft_hide meta). Post BODY never disclosed (only title/author/dates/counts, all esc_html/esc_url).
 Private/protected NOT exposed (status = draft/future/pending only). Not attacker-parameterized (anon can't pick template/status/ids).
No wp_ajax/nopriv/rest/admin-post. save_post metabox nonce+current_user_can (correct). Widget admin+sanitized.
FPs: orderby whitelist (no $wpdb), date strpbrk rejects <>"'\, template wp_kses, folder preg_replace alnum. No unserialize/eval.

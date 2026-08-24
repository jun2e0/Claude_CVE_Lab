# popular-authors v1.5.0 — CANDIDATE (contributor stored XSS)
## Finding 1: stored XSS via shortcode/block wrapper attrs (Contributor+)
Entry (no cap/nonce, runs on render): Shortcodes::wzpa_popular_authors (frontend/class-shortcodes.php:46) shortcode_atts
 merges Display::list_popular_authors_args defaults (class-display.php:527-530) which INCLUDE before_list/before_list_item/after_list/after_list_item
 -> attacker-supplyable shortcode attrs. Also block render (blocks/class-blocks.php:129) wp_parse_args(other_attributes string) -> parse_str override.
Sink: class-display.php:147/176/210/214 $output .= $args['before_list'...] UNESCAPED -> echo (widget :225 / functions.php:28 / display :237).
PoC: [wzpa_popular_authors before_list_item="<script>alert(document.cookie)</script>"] or block other_attributes=before_list_item=<script>...
 -> fires on render (front / admin reviewing pending post). Needs Top10 active + >=1 author w/ published post (if($authors) :146).
Confidence MED-HIGH (path unescaped+reachable; KSES-persistence needs dynamic confirm - block JSON in HTML comment + dynamic render bypasses save-KSES).
FPs: author $name unescaped :182-189 (core sanitizes profile names, like wp_list_authors); widget title wp_strip_all_tags+edit_theme_options.
SQLi neg (get_popular_author_ids all prepare %d/%s + (int)); no AJAX/REST/save handler (Top10 owns save, manage_options); no RCE/POI.
DYNAMIC (2026-08-24): NOT contributor-exploitable -> FALSE POSITIVE for mVDP. wp_kses_post on contributor save STRIPS all payloads: <script>->text, <img onerror>-> onerror removed, block comment entity-encoded. Only admin (unfiltered_html/manage_options settings) can set wrapper attrs -> admin SELF-XSS. OUT of scope.
STATUS: FALSE POSITIVE (admin self-XSS only).

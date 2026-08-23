# progress-bar v2.2.4 — OUT OF SCOPE (CSS-only injection, no JS)
Only defect: wppb_sanitize_color() functions.php:240-266 returns input UNCHANGED if it contains 'rgb('
 (guard skipped) -> color= shortcode attr (contributor+). Sink functions.php:203 style="...background:{$color}".
 BUT wrapped in esc_attr() (:147/149) -> can't break attribute/inject tag/handler. Survives ;:()/ spaces =
 arbitrary CSS declarations on one span (external background:url beaconing), NO script exec. CVSS ~2-3.
 -> almost certainly OUT of mVDP (no measurable security impact for CSS-only).
No SQLi/RCE/POI/missing-authz/$wpdb/ajax/rest. Mature post-hardening build (2.2.0 XSS fixes). All output escaped.

# latex2html v2.6.3 — 2 CANDIDATES (contributor stored XSS), RCE neg
Render = client MathJax from CDN (core.php:146); NO local latex/exec/write18 -> RCE FALSE.
Entry = add_filter('the_content',...,99) (core.php:102) = post content, Contributor+. Transform runs at prio 99
 AFTER wp_kses_post, so plain-text LaTeX payloads survive kses and become HTML only at render (render-time XSS bypass).
## F1 (HIGH, strongest): \ref/\label unquoted-attr injection
 l2h_latex_parse_ref core.php:637/639: str_replace -> "<a class='latex_ref' href=#$refid>$refnum</a>" (UNQUOTED href).
 $refid from \label{(.*?)} (thm env, core.php:372/417) char class = anything but } -> spaces/=/attr syntax pass. No esc_attr (contrast fig :437 which escapes).
 PoC: \begin{thm}\label{x onmouseover=alert(document.cookie) y}\end{thm} \ref{x onmouseover=alert(document.cookie) y}
  -> <a ... href=#x onmouseover=alert(document.cookie) y> auto-fires on hover, no click/quotes. Also else-branch :632/639 reflects unknown id unescaped in span.
## F2 (HIGH): \url/\href unescaped href
 core.php:301/303: '<a href="$3" ...>' no esc_url/esc_attr. \url{javascript:alert(document.cookie)} -> clickable js: XSS.
 attr-breakout \url{x" onmouseover="alert(1)} depends on " surviving wptexturize (less reliable); js: variant reliable.
## FPs: bibtex render unescaped (bibtex.php:342) but only writer admin_post_bibtex manage_options-gated -> admin self-XSS.
 admin_post_bibtex nonce-no-cap (settings.php:106) A-type (bibtex nonce only on manage_options page). \cite SQL prepared (%s). No POI.
Impact: contributor stored XSS -> fires in admin/editor session -> nonce/session theft -> takeover. mVDP IN (contributor XSS measurable). Fires WITHOUT unfiltered_html.
DYNAMIC (2026-08-24): F2 CONFIRMED (Rl{javascript:alert(document.domain)} -> <a href="javascript:...">, contributor, survives kses, UI:R click). F1 NOT reproduced (theorem env not parsed in 2.6.3 render - end/ef corrupted by earlier filter; label never registers). F2-breakout fails (wptexturize curls ").
STATUS: F2 confirmed click-based contributor stored XSS. Assessing venue (UI:R).

CVE quick: not_found -> probably_new. Venue: Patchstack mVDP + WPScan IN (standard OUT contributor). CVSS ~5.4.
Chaining: F2 contributor stored XSS (js: href) -> admin/editor clicks link -> JS in their session -> nonce/session theft -> account takeover (UI:R click).
STATUS: F2 CONFIRMED (click-based contributor stored XSS), package PoC. F1 unconfirmed (theorem env not parsed in 2.6.3) - report source-only, not packaged.

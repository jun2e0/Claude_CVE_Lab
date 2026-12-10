# Round Report — 20261210 (VDP mode, round 4) — low band 1k–5k

- Mode: **VDP** (`--vdp`, 3-year freshness), 1 round, **10-agent fan-out** engine1
- Band: installs **1000–5000** (user's call — switched to the low band after a KB analysis showed 36% of our 653 confirmed findings came from 1k–5k installs and 56% from <5k, vs the audited 10k–100k mid-zone that yielded 0/30 over the prior 3 rounds)
- Picker: `pick_targets.py --count 10 --min 1000 --max 5000 --random --seed 338211 --auto --vdp`
  - freshness [VDP]: `--max-age-years 3` → keep last_updated >= 2023-12-10; **dropped 331 stale**
  - band-scan (hdr ≥1000): fetched 7750 plugins / 31 API calls, stopped after 3 pages below 1000 installs; pool 744
- Bulk scan: all backstops ON (engine0/1b/2/4/7/8). Log: `_bulklog_20261210_vdp4.txt`. Candidates: 6; x-ver FP 27.
- engine1: **10 subagents, one per target**. NOTE: low-band plugins are tiny → 7/10 scored surface 0.0 (automation finds little), so the fan-out read **each plugin in full** — surface 0.0 is "no auto-candidate," not "safe."

## Result: 10 targets, **0 confirmed**

| plugin | ver | surface | fan-out verdict |
|---|---|---|---|
| elmo-privacylab | 1.3.0 | 12.0 | CLEAN — only writer `admin_menu_submit` is `manage_options`+nonce; unauth `wp_head` emits a `<script src>` from admin-set, `sanitize_text_field`+`esc_attr` options; no $wpdb/unserialize/$_FILES. scanner high_risk/vdp_high = static include + escaped admin echo (FP) |
| blockmeister | 3.1.12 | 4.0 | CLEAN — pure CPT plugin, caps `administrator`-only (Activator.php:51); import `publish_blockmeister_patterns`+`import`+nonce; content double-KSES'd (store + render keyed to viewer's unfiltered_html); JSON upload hard-rejects non-`.json`; `__return_true` hit is a `disable_months_dropdown` UI filter (not a permission_callback) |
| events-block | 1.0.9 | 3.0 | CLEAN — 2 render_callbacks sanitize+escape every attr (sanitize_key/sanitize_hex_color/esc_html); string attrs (eventImage/Alt) never echoed server-side (`save:()=>null`, image is a core InnerBlock); 2 AJAX both nonce+`activate_plugins`/`update_plugins`; only $wpdb is `SELECT VERSION()` |
| very-simple-meta-description | 8.2 | 0.0 | CLEAN — all 9 `<meta content>` echoes `esc_attr`+`wp_strip_all_tags`; settings via Settings API (manage_options+nonce); only SQL is hardcoded uninstall DELETE. The classic "per-post meta desc raw into content=" bug is absent (escaped at sink) |
| admin-taxonomy-filter | 1.0.5 | 0.0 | CLEAN — loads only under `is_admin()`; lone tainted value `$_GET[query_var]` feeds `wp_dropdown_categories(selected=>)` (compared, never echoed); settings via Settings API; no $wpdb/ajax/rest |
| woo-free-shipping-bar | 1.3.4 | 0.0 | CLEAN — only writer `save_settings` = `manage_options`+nonce; bar message double-guarded (`sanitize_text_field` at write + `kses_bar_html` at output); custom_css `sanitize_custom_css` strips @import/expression/url(; no ajax/nopriv/$wpdb |
| html5-maps | 1.7.2.1 | 0.0 | CLEAN — hardened/remediated build; admin pages `manage_options`; export `free_map_require_admin`+`check_admin_referer`; 2 unauth `parse_request` endpoints are READ-ONLY, emit only admin-stored `wp_kses_post`/JSON-escaped data; no $wpdb (data in site option), no $_FILES, no outbound HTTP |
| wp-site-verification-tool | 1.0.10 | 0.0 | CLEAN — `do_head()` echoes verification meta raw (by design, no sanitize cb) BUT writer is Settings-API admin+nonce only → admin self-XSS. Unauth `init` `redirect()` serves stored `contents` at a predictable path (loose `stripos` match) = clean HTML-delivery primitive, exploitable only if chained to a separate option-write (none here) |
| prettyphoto | 1.2.5 | 0.0 | CLEAN — no ajax/rest/$wpdb/$_FILES; bundled prettyPhoto JS is the **patched 3.1.6** (hash parser strips `<>`, CVE-2013-6837 fixed); one unescaped `title=` from image alt (functions L45) is Author+-gated and `wp_kses_post`-stripped at post-save for non-`unfiltered_html` roles → author/kses-gated self-XSS |
| widget-visibility-time-scheduler | 5.3.13 | 0.0 | CLEAN — only data hooks are WP-core widget save/render (`edit_theme_options`+nonce by core); all stored values forced to int/whitelist token (absint+range, in_array Show/Hide); frontend echoes nothing; no $wpdb/unserialize/ajax |

## 5-class + BAC coverage (sign-off)
- **SSRF:** reviewed (events-block hardcoded feedback URL, woo-free-shipping wp.org only, html5-maps no outbound, elmo emits client `<script src>` not server fetch) — none attacker-controlled
- **XSS:** reviewed (very-simple-meta esc_attr, wp-site-verification admin-only raw head, prettyphoto author/kses-gated, blockmeister double-KSES, events-block escaped attrs, woo-bar kses) — all admin/author-gated or escaped at sink
- **SQLi:** reviewed (events-block literal, html5-maps none, admin-taxonomy-filter dropdown-select only, blockmeister prepared) — no tainted concatenation anywhere
- **RCE / file upload:** reviewed (blockmeister JSON-only hard reject, no $_FILES elsewhere) — none
- **POI:** reviewed — no `unserialize` of request data in any target (widget settings via core only)
- **BAC / missing-auth:** reviewed (all settings saves via Settings API or explicit manage_options+nonce; blockmeister admin-only caps; events-block AJAX nonce+cap) — no low-priv write path

## Residuals (all static-closed, admin/author-gated — no engine3 candidate)
1. **wp-site-verification-tool** — unauth same-origin raw-HTML delivery at a predictable path; becomes stored-XSS only if chained to a separate arbitrary-option-write primitive (none in-plugin). CSP-bypass shaped; not reportable alone.
2. **prettyphoto** — unescaped `title=` from image alt (functions L45); Author+ to set, `wp_kses_post` strips the breakout at post-save for non-`unfiltered_html` roles → self-XSS.
3. **blockmeister** — render-time `unfiltered_html` check keys off the VIEWER; only interesting if a membership plugin grants the CPT caps to a low role w/o unfiltered_html, and even then store+render double-KSES should hold.

## Note on the band
These particular 10 happened to be tiny/hardened (7 at surface 0.0, several explicitly post-remediation builds). The 1k–5k recommendation is statistical (36% of historical confirmed) — per-round variance is high; a clean draw here doesn't move the band's expected yield. Lab untouched (targets downloaded, none installed).

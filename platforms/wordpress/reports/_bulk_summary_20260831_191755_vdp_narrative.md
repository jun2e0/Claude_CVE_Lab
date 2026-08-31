# VDP Round 2 — band 1,000–30,000 · seed 1467507 · 2026-08-31

**Mode:** VDP (`pick_targets --count 10 --vdp --auto`; all 10 fanned out to subagents for manual source read). Backstops fully on (engine 0/1b/2/4/7/8; semgrep + axes not skipped).
**Selection:** band 1k–30k, seed 1467507, `--band-scan`. Freshness [VDP]: dropped 523 stale + 0 unknown-age. Directory cache reused (`popular_60_pp250_band1000.json`, age 1.5h). Pool ample — no top-up.
**Result:** **0 confirmed / 0 candidates / 0 UNREAD — a genuinely clean round.** Both the automated engines (0 candidates, 29 cross-verified FPs suppressed) and 10 thorough subagent source reads found nothing submittable.

## Round Summary (machine-generated — coverage_reconcile.py)

```
Targets 10 / Candidates 0 / Confirmed 0 / Manual-FP 0 / UNREAD 0
진입점 스윕(§H-7c): 완주 10/10, 진입점 7, NO-GUARD 1(비민감), nopriv+논스만 0, 미가드∩민감객체 0
engine7 축(§H): none raised (0 candidates)
GATE: PASS (UNREAD=0, CVE-DD=0, CHAIN=0, SWEEP=10/10)
```
> ⚠ engine8's entry-point sweep undercounted (found 0 for 5 targets: the two demo importers, sortable-word-count, curatorio, sqlite) because those use non-standard registration (class/trait callbacks, shortcodes, WC gateway classes) its parser doesn't enumerate. The VDP fan-out read those entry points directly, so coverage is real, not a silent zero — see per-target notes below.

## Targets (10) — all clean, why

| # | slug | ver | installs | why clean (from source read) |
|---|---|---|---|---|
| 1 | bangladeshi-payments-mobile | 1.5.1 | 1,000 | 60k LOC payment plugin, but **no IPN/webhook/callback and no signature code**: the 4 gateways (bKash/Nagad/Rocket/Upay) only store phone+trx as post meta and set the order **on-hold** (never payment_complete), so confirmation always needs a manual admin action. Amount from `WC()->cart`/`$order->get_total()`, not client. Checkout gated by WC nonce + per-gateway nonce. No `$wpdb`/SQL, no SSRF, output all escaped. |
| 2 | sqlite-database-integration | 3.0.1 | 4,000 | 21k LOC SQL-dialect translator (drop-in `db.php`). **No own HTTP entry points**; all SQL comes from wpdb/core, not a request. Admin page + `sqlite_activation` admin_init handler both `current_user_can(manage_options)` + `check_admin_referer('sqlite-install')`. `unserialize` sites read the WP-core `active_plugins` option (FP). |
| 3 | themes-artist-demo-importer | 1.0.16 | 1,000 | **Thin OCDI wrapper** — no own entry points, no `$_GET/$_POST/$_FILES` reads. The real import/fetch/upload/zip logic is in the third-party **One Click Demo Import** (vendor). Registers hardcoded LOCAL demo URLs (`plugin_dir_url`, no SSRF) + a `pt-ocdi/after_import` callback that runs only inside OCDI's admin+nonce-gated flow. |
| 4 | flawless-themes-demo-importer | 1.0.19 | 1,000 | Same as #3 — thin OCDI config wrapper, zero superglobal reads, hardcoded local demo URLs, after_import option writes only inside OCDI's gated import. |
| 5 | coming-soon-for-woocommerce | 1.1.3 | 1,000 | **Badge-display** plugin (not a full-site gate → no bypass surface). AJAX wizard is login+`check_ajax_referer` (writes only display timers). Options writer is `manage_options`+`check_admin_referer`. Badge values → `sanitize_title`/`intval` + `esc_html`. (Found a dead-branch nonce bug that fails **closed** — not exploitable.) |
| 6 | comunas-de-chile-para-woocommerce | 2026.01.25 | 2,000 | 753 LOC WC region addon — no request-driven option/DB writes without cap; thin. |
| 7 | ellipsis-human-presence-technology | 3.4.51 | 1,000 | One AJAX (login+nonce, flips a form flag). admin_init handlers each `current_user_can(manage_options)` at the top — **§G-2d param-only bypass does not apply**. SSRF considered: cookie sessionid injects only into the path *after* a fixed host (`api.humanpresence.io`) → host unchangeable → not SSRF. Debug `$_POST` capture = admin-gated self-XSS at most. |
| 8 | sortable-word-count-reloaded | 1.0.3 | 2,000 | 218 LOC sortable admin column; no request input reaches SQL/output. |
| 9 | curatorio | 1.9.7 | 2,000 | Social-feed aggregator: no unauth entry points; shortcode output-only; settings via WP Settings API (`options.php`, manage_options). Reflected-XSS-via-`add_query_arg` considered but `wp_kses`-encoded + admin-only (§G-8/self-XSS). `feed_id` `esc_js`'d + regex-constrained. |
| 10 | default-post-author | 2.2 | 1,000 | 655 LOC; admin-only settings, author id validated. |

## High-risk class coverage (§H) — all 10 read via fan-out

- **SQLi:** 0 — bangladeshi/sqlite/coming-soon/curatorio checked; no `$wpdb` request-fed queries (payment plugin uses WC APIs; sqlite processes only core-originated SQL).
- **RCE / POI:** 0 — no eval/dynamic-include of input; `unserialize` sites are WP-core options (sqlite) — FP.
- **SSRF:** 0 — payment QR is a browser `<img>` to a fixed host; importers' remote fetch is OCDI (vendor) with hardcoded local URLs; ellipsis/curatorio destinations are fixed hosts. No request-controlled destination.
- **XSS:** 0 real — coming-soon badge (sanitize_title+esc_html), curatorio add_query_arg (wp_kses, admin-only), ellipsis debug (admin-gated). No site-wide stored / executing reflected.
- **Upload / LFI / traversal:** 0 — no own upload/import handler (importers delegate to OCDI); no request-controlled paths.
- **Payment (WPScan-relevant):** 0 — bangladeshi gateways set on-hold + manual confirmation, no IPN/signature/amount-trust. No order/status manipulation.
- **BAC (§H-BAC):** A-type only (all state-changers login+cap/nonce gated); **no B-type** (nothing unauth/low-priv reaches a sensitive sink). §G-2d admin_init-param-only pattern explicitly checked on sqlite/ellipsis/coming-soon — all gate on capability, not just `$_GET['page']`.
- **VDP-qualified shapes present (§H-7c):** **0** — swept + read, none found.

## Notable (not a vuln, worth recording)

- **Demo-importer delegation:** `themes-artist-demo-importer` and `flawless-themes-demo-importer` are config-only wrappers around **One Click Demo Import (OCDI)**. Any import/upload/SSRF risk lives in OCDI, not these plugins — the "importer goldmine" heuristic points at the wrong package here. Recorded so a future round doesn't re-chase these two.

## Comparison to round 1 (seed 9776396)

Round 1 (same band/mode) yielded 2 WPScan-tier confirmations (unauth report disclosure, CSRF path-traversal). Round 2 yielded 0. Both are honest outcomes for this low-install band — high-impact unauth bugs (SQLi/RCE/POI/credential exposure) remain scarce here; when they appear they are WPScan-tier. No lab changes were needed this round (no dynamic verification — nothing to confirm).

# mVDP Round — 2026-09-01 09:44:05 (mVDP mode, RCE-chain hunt, lead-auditor driven)

**Mode:** mVDP with `--include-scanned` (re-inspect allowed, per user 2026-09-01). Goal set by user: **hunt High+ severity and chain primitives toward RCE**; escalate low-severity by chaining.
**Selection:** `pick_targets.py --count 10 --random --seed 6103 --mvdp --include-scanned --auto` → 10/954 mVDP targets.
**Drive model:** lead auditor (me) personally deep-read the highest-surface targets and drove all chaining; recon subagents were dispatched for the other 8 but **were killed mid-run by a session rate-limit (429)** — I completed those as a targeted personal sweep (unauth entry points + RCE-primitive grep) instead of re-spawning.
**Result:** 10 audited, **0 High+ confirmed, 0 RCE chain**. No low-severity primitive worth chaining surfaced (sinks were guarded). Honest negative round.

## Recon surface (bulk_scan)
| Target | Ver | installs | surface | note |
|--------|-----|---------|---------|------|
| accessibility-checker | 1.48.0 | 10,000 | 92.0 | authz=8, poi=8 (engine7) — top surface |
| fluent-security (FluentAuth) | 2.1.2 | 10,000 | 74.5 | unguarded+sensitive=3, poi=3, auth plugin |
| advanced-woo-labels | 2.50 | 10,000 | 15.5 | |
| knowledgebase | 3.1.3 | 100 | 14.25 | unauth `wzkb_live_search` |
| acymailing | 11.0.4 | 6,000 | 12.0 | large mail app, many file_put_contents |
| contextual-related-posts | 4.4.0 | 50,000 | 10.25 | unauth REST → SQL |
| trusted-shops...woocommerce | 2.0.6 | 6,000 | 5.5 | integration/webhook |
| foogallery | 3.2.6 | 100,000 | 4.5 | gallery/upload |
| pofily-woo-product-filters | — | 600 | 0.0 | |
| redis-woo-dynamic-pricing | — | 100 | 0.0 | |

## Personally deep-read (lead auditor) — top 3, all hardened

**accessibility-checker 1.48.0 (surface 92) — HARDENED.**
- No non-vendor `unserialize`, so the engine7 "poi=8" has no reachable request→unserialize sink → **no POI→RCE route**.
- Unauth handler `wp_ajax_nopriv_edac_frontend_highlight_ajax` (`admin/class-frontend-highlight.php:59`) only registers behind a filter (default false); even then: `check_ajax_referer` + `post_password_required` + `is_post_publicly_viewable` gate, and the SQL uses `$wpdb->prepare('... %i ... %d ...')`. Dynamic `FixesPage::{$field_type}()` dispatch uses a server-side rule-config `type`, not request input. Code carries explicit 2026-08 permissions-hardening comments.
- 11 REST routes + Fixes routes all carry non-trivial `permission_callback`s (no `__return_true`).

**contextual-related-posts 4.4.0 (unauth REST) — HARDENED.**
- `/contextual-related-posts/v1/posts` `permission_callback` returns true for non-edit context = effectively unauth read, BUT: `limit` clamped (`sanitize_limit`, max 100, added 4.4.0); `exclude_post_ids`/`exclude_categories` → `wp_parse_id_list()` (ints); `post_types` → passed to **WP_Query** via `$query->set('post_type', …)` (`includes/class-crp-core-query.php:752`), so core escapes `post_type IN(...)`. Custom `posts_where` MATCH/LIKE all use `$wpdb->prepare`/`esc_like`. `orderby` is **not** a REST param → not attacker-reachable. Per-post `check_read_permission` gates output. **No unauth SQLi.**

**fluent-security / FluentAuth 2.1.2 (surface 74.5, auth plugin) — HARDENED.** Richest unauth surface this round; the natural high-impact class here is auth-bypass/ATO, read end-to-end:
- **Google One-Tap** (`wp_ajax_nopriv_fluent_security_google_one_tap_login`): `GoogleAuthService::verifyClientToken()` POSTs the id_token to Google `oauth2.googleapis.com/tokeninfo` (Google validates signature/expiry server-side) **and** checks `aud == configured google_client_id`. Forged tokens get no valid `aud` → rejected. Not forgeable ATO. (Minor: `email_verified` not checked — edge case needing attacker to control an email domain; low practical severity.)
- **Magic login** (`wp_ajax_nopriv_fls_magic_send_magic_email` + `?fls_al=`): token = `md5(user_id . wp_generate_uuid4() . mt_rand)` (CSPRNG uuid4, 128-bit), stored `wp_hash_password`, verified with `wp_check_password`, single-use (status issued→used), expiry-checked, and the link is **emailed only to the registered address** (AJAX response never returns the token). nonce + per-IP rate limit on issuance. Not an ATO.
- `call_user_func*` sites are all inside the bundled DB query-builder library (Viocon/QueryBuilder), driven by internal method names, not request input.

## Targeted sweep — other 7 (recon interrupted, personally swept)
- **Unauth entry points:** only `knowledgebase wzkb_live_search` (verified: `$_POST['s']`→`sanitize_text_field`→WP_Query `s`; `product_id`→`absint`→tax_query term_id; JSON output of publish-only titles/links — no SQLi/XSS) and a nonce-gated `redis-woo` nopriv price-read (recon: no sink). foogallery's `__return_true` is a feature-flag `enabled_callback`, not a REST gate.
- **RCE-primitive grep** (`unserialize($_REQUEST)`, `eval`, `assert`, dynamic `include $_`, `extract($_)`, `preg_replace /e`, `create_function`, `system/exec/passthru/popen/proc_open`, `move_uploaded_file`): **none reachable from request**. acymailing has many `file_put_contents`, but all in admin `back/` controllers (thumbnail/export/cron/log writes) — capability-gated, filename/content not request-controlled to write executable PHP. pofily's "file_put_contents" hits are a system-status display table, not a sink.

## Verdict & honesty note
- **No High+ finding, no RCE chain, no chainable low-severity primitive.** The RCE goal was not reachable on this target set: POI had no request→unserialize sink, no unauth file-write-to-PHP exists, and the auth surfaces verify tokens correctly. I did **not** manufacture a chain.
- Coverage caveat: the top-3 were line-traced end-to-end; the other 7 got a focused sweep (unauth entrypoints + RCE-primitive grep + the interrupted recon's partial notes, which all trended nonce/capability-guarded), not an exhaustive per-line read. A future pass could deep-read acymailing's admin file-write paths for an authenticated arbitrary-file-write→RCE (admin-gated = low VDP value) and advanced-woo-labels' serialized rule storage.
- **Hygiene:** static-only round — no plugin activated, no dynamic artifacts, baseline (0 active plugins) intact. `rt_wordpress_wpcli` had exited earlier and was restarted.

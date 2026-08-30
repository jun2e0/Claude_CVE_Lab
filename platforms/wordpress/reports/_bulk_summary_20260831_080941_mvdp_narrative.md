# mVDP Round Narrative — 2026-08-31 08:09:41

- **Mode:** mVDP (multi-agent fan-out; 10 targets from Patchstack managed-VDP directory)
- **Selection:** `pick_targets.py --count 10 --random --seed 82888 --mvdp --auto` — no band (mVDP rule), floor `installs>=1`. Coverage note: **10/24 targets** in pool at this seed. mVDP scope 1226 programs (fetched 2026-08-28).
- **Scan backstops (bulk_scan, all engines on):** `_bulk_summary_20260831_074956.md`. All 10 scored surface 0.0 — read anyway per mVDP discipline.
- **engine1:** 10 targets fanned out to subagents (full `grep -rn` source reads, VDP-class aim-line).

## Result: 10 targets, **0 confirmed**. 1 dynamically-refuted, 1 high-value unconfirmed static candidate, rest clean.

No submission this round. One candidate was refuted by dynamic testing (engine3); the strongest remaining candidate needs a 3-plugin dependency stack + POP gadget to confirm and was not submitted (Patchstack bans AI-assumption submissions).

## Per-target verdicts

| # | slug | ver | installs | verdict |
|---|------|-----|----------|---------|
| 1 | fewc-extra-checkout-fields-for-woocommerce | 1.0.15 | 700 | CLEAN — both AJAX handlers nonce+cap gated; customer field values `wp_kses_post` on every render; no `woocommerce_admin_order_*` hook so no stored-XSS-to-admin sink; no `$_FILES`. |
| 2 | ninja-signature-contract-forms-add-on | 3.2.4 | 300 | **UNCONFIRMED CANDIDATE (POI)** — see below. Not submitted. |
| 3 | eventin-divi-addon | 1.1.0 | 800 | CLEAN (mVDP bar) — 35 REST preview routes all `edit_posts`; template_redirect frame `edit_posts`-gated. Two residuals: contributor shortcode-attribute injection (`sanitize_text_field` doesn't strip single-quote → attribute breakout into core Eventin shortcodes, bounded/contributor); `/events-attendee-list-pro-preview` PII depends on core shortcode's own cap — can't confirm from addon. Both hinge on core plugin, contributor-gated. |
| 4 | ultimate-integration-for-telegram | 1.5.4 | 20 | CLEAN (below floor) — unauth webhook `handle_bot_webhook` has no Telegram `secret_token` validation → bot-message spoofing with STATIC help text only; no WP DB/option/SSRF impact. Below CIA floor, not submitted. Authed AJAX effectively admin-only (nonce emitted only on `manage_options` page). |
| 5 | magic-coupon | 2.3 | 100 | CLEAN — `$_GET['mcoupon']` → `sanitize_text_field`, coupon lookup via WC core (no raw SQL), only applies coupons admin explicitly marked `magic_coupon_enable=yes`; output `wp_kses_post`; no SSRF/POI/upload. |
| 6 | seriously-simple-stats | 1.8.0 | 5000 | CLEAN — every request-fed `$wpdb` is `prepare`d `%d` or integer-only `IN()`; `orderby`/`order` sorted in PHP (never in SQL) + whitelisted; unauth `track_hit` uses parameterized `$wpdb->insert`; stored ip/referrer never echoed. |
| 7 | contact-form-by-supsystic | 1.10.2 | 6000 | **REFUTED by engine3** — see below. Not a vuln. |
| 8 | blacklist-updater | 1.0.2 | 4000 | CLEAN — reads zero request input; fetch URL is a hardcoded GitHub literal (no SSRF); only cron writes the comment-blocklist option; no user-reachable trigger. |
| 9 | modula-final-tiles-migrator | 1.0.0 | 100 | CLEAN — 2 AJAX actions `wp_ajax_` only (login req) + `check_ajax_referer`; all SQL `%d`-prepared; no unserialize; no cap check but nonce minted only on parent Modula `manage_options` screen → not B-type without a nonce leak (out of scope for these 3 files). |
| 10 | all-in-one-facebook-like-widget | 2.3.1 | 1000 | CLEAN — only surface is WP_Widget lifecycle (`edit_theme_options`+core nonce); `update()` sanitizes, `widget()`/`form()` `esc_attr`/`esc_html`/`esc_js` on every echo; no DB/file/SSRF. |

## #7 contact-form-by-supsystic — REFUTED (engine3 dynamic)

**Static chain (looked real):** unauth `contact` AJAX action (`nopriv`, reachable; nonce `contact-{id}` is printed publicly in the form HTML, `views/forms.php:588`) → `saveContact` stores `'ip' => utilsCfs::getIP()` (`classes/utils.php:77`, returns **raw** `X-Forwarded-For`/`HTTP_CLIENT_IP`/etc, no validation) via `$wpdb->insert` with **no HTML escaping** (`classes/model.php:329`) → admin submissions viewer renders it with jQuery `.html(standardFields[i].val)` where `val = contact.ip` (`modules/forms/js/admin.forms.contacts.list.js:199`). Field values are `esc_html`'d (`dbCfs::prepareHtmlIn`) but `ip` is added afterward and bypasses it. Patchstack shows no XSS affecting ≥1.10.0 (last XSS fixed in 1.10.0), so it looked novel.

**Dynamic result (lab, seed 82888):** Installed 1.10.2, default form id=1 already ships `save_contacts='1'`. Computed the anonymous nonce (`wp_create_nonce('contact-1')`, uid 0) and sent a genuine **unauthenticated** POST to `admin-ajax.php` (`pl=cfs&mod=forms&action=contact&reqType=ajax&id=1&_wpnonce=…` + required fields) with header `X-Forwarded-For: <img src=x onerror=alert(document.cookie)>`. Response: success ("Thank you for contacting us!") — **but `cfs_contacts` stayed empty.**

**Root cause of refutation:** `cfs_contacts.ip` is **`varchar(16)`**. WP `$wpdb->insert` (strict) rejects the >16-char payload with *"the supplied value may be too long"* — nothing is stored. No script-executing HTML fits in 16 chars (`<script></script>`=17, `<img src=x onerror=`=19 before any handler body). The raw `getIP` value is stored **only** in this 16-char column; `url` is `esc_html`+`varchar(255)`, `fields` is `esc_html`+`text`. **Not exploitable.** The subagent's static read missed the column-length cap. Clean example of engine3 preventing an over-claim. Lab restored (plugin removed, no active plugins, no residual rows/files).

## #2 ninja-signature-contract-forms-add-on — UNCONFIRMED POI candidate (not submitted)

**Class:** PHP Object Injection (unconditional-qualifying). **Sinks (verified in source):** `includes/esig-nf-settings.php:668` `return unserialize($value[0])` and `:661` `unserialize($dataArray)`; `is_serialized()` (`:594` accepts `case 'O'`, `:623` `@unserialize($value)`) instantiates an `O:` payload during "validation" too. **Input path (static):** unauthenticated Ninja Forms submit → `esig_invite_document()` stores `serialize(get_post_meta($post_id))` as meta `esig_ninja_submission_value` → the `[esigninja field_id=N]` shortcode render → `ninja_submission()` → the field string `$value[0]` (attacker-controlled) reaches `unserialize`. Array field values are returned un-sanitized by `esig_esig_nfds_get`, and an `O:` string carries no HTML so it survives NF storage.

**Why not confirmed / not submitted:** This is a *bridge add-on* — the vulnerable path only loads with **Ninja Forms + WP E-Signature core** installed and a form configured with the e-signature action plus a document embedding `[esigninja]`. Realizing impact beyond object instantiation needs a POP gadget in loaded classes. Confirming reachability requires that full 3-plugin stack (not built this round). No add-on-specific CVE found (the public Ninja Forms POI CVEs are in core, ≤3.6.10/≤3.11.1, different code). Recorded as a follow-up candidate; **do not submit until dynamically confirmed** in the lab with the dependency stack + a probe gadget.

## Five-class coverage (round-level)
- **SQLi:** candidates 0 confirmed — heavily hunted in seriously-simple-stats (#6, all `%d`/integer-only) and modula (#9, `%d`).
- **RCE / POI / upload:** 1 POI **candidate** (ninja #2, unconfirmed, see above); no RCE/upload anywhere.
- **SSRF / file read / LFI:** candidates 0 — telegram (#4) outbound host not attacker-influenced; blacklist-updater (#8) fetch URL hardcoded.
- **XSS (unauth/contributor):** 1 refuted (supsystic #7, varchar(16)); eventin (#3) contributor attribute-injection residual (bounded, core-dependent); no confirmed.
- **BAC / IDOR:** candidates 0 — modula (#9) missing-cap but nonce-gated (not B-type); telegram authed-AJAX admin-only; fewc/magic-coupon ownership/server-side-derived.

## Notes
- Round consumed ~1.06M subagent tokens (10 fan-out reads) + engine3 dynamic session on supsystic.
- Two heavily-audited, current-version targets (supsystic 1.10.2, seriously-simple-stats 1.8.0) held up; the one live-looking XSS was killed by a schema constraint only dynamic testing surfaced.

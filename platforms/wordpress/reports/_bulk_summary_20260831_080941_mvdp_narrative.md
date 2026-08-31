# mVDP Round Narrative — 2026-08-31 08:09:41

- **Mode:** mVDP (multi-agent fan-out; 10 targets from Patchstack managed-VDP directory)
- **Selection:** `pick_targets.py --count 10 --random --seed 82888 --mvdp --auto` — no band (mVDP rule), floor `installs>=1`. Coverage note: **10/24 targets** in pool at this seed. mVDP scope 1226 programs (fetched 2026-08-28).
- **Scan backstops (bulk_scan, all engines on):** `_bulk_summary_20260831_074956.md`. All 10 scored surface 0.0 — read anyway per mVDP discipline.
- **engine1:** 10 targets fanned out to subagents (full `grep -rn` source reads, VDP-class aim-line).

## Result: 10 targets, **0 confirmed**. 2 dynamically-refuted (engine3), rest clean.

No submission this round. Two candidates were refuted by dynamic testing (engine3): supsystic XSS by varchar(16) column constraint, ninja-signature POI by WP's `maybe_serialize` defense wrapping `O:` payloads.

## Per-target verdicts

| # | slug | ver | installs | verdict |
|---|------|-----|----------|---------|
| 1 | fewc-extra-checkout-fields-for-woocommerce | 1.0.15 | 700 | CLEAN — both AJAX handlers nonce+cap gated; customer field values `wp_kses_post` on every render; no `woocommerce_admin_order_*` hook so no stored-XSS-to-admin sink; no `$_FILES`. |
| 2 | ninja-signature-contract-forms-add-on | 3.2.4 | 300 | **REFUTED (POI)** — engine3 dynamic: WP `maybe_serialize` wraps `O:` payload → unserialize yields string, not object. See below. |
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

## #2 ninja-signature-contract-forms-add-on — REFUTED POI (engine3 dynamic, 2026-08-31)

**Class:** PHP Object Injection (unconditional-qualifying). **Sinks (verified in source):** `includes/esig-nf-settings.php:668` `return unserialize($value[0])` and `:661` `unserialize($dataArray)`; `is_serialized()` (`:594` accepts `case 'O'`, `:623` `@unserialize($value)`) instantiates an `O:` payload during "validation" too. **Input path (static):** unauthenticated Ninja Forms submit → `esig_invite_document()` stores `serialize(get_post_meta($post_id))` as meta `esig_ninja_submission_value` → the `[esigninja field_id=N]` shortcode render → `ninja_submission()` → the field string `$value[0]` (attacker-controlled) reaches `unserialize`. Array field values are returned un-sanitized by `esig_nfds_get`, and an `O:` string carries no HTML so it survives NF storage.

**Dynamic result (lab, 2026-08-31):** Built a minimal WP E-Signature core stub (mu-plugin providing `WP_E_Sig()` singleton + meta service backed by `$wpdb` — no `maybe_serialize`), deployed canary mu-plugin (`POI_Canary` with `__wakeup` → `update_option` marker), activated Ninja Forms 3.15.1 + addon 3.2.4, created NF form + textbox field, stored `O:10:"POI_Canary":0:{}` as field value, set up stub meta, and triggered `ESIG_NF_SETTING::genarate_all_value()`. **Canary did NOT fire.** Direct `unserialize('O:10:"POI_Canary":0:{}')` DID instantiate the object (test 1 passed), proving the canary class works.

**Root cause of refutation:** WP's `update_post_meta()` calls `maybe_serialize()` which detects the `O:` payload as serialized data and wraps it: `serialize('O:10:...')` → `s:22:"O:10:..."`. The addon reads all meta via `get_post_meta($post_id)` **without a specific key**, which returns **raw DB values without `maybe_unserialize`** — the `s:22:` wrapper is preserved. When `esig_invite_document()` calls `serialize(get_post_meta($post_id))`, the field value enters the serialization chain already double-wrapped. Later, `genarate_all_value()` → `unserialize($dataArray)` peels the outer layer; the field value is still `s:22:"O:10:..."`. The addon's `is_serialized()` detects this as serialized, and `unserialize('s:22:...')` returns `'O:10:"POI_Canary":0:{}'` — a **string**, not an object. No object instantiation occurs. Verified empirically: `V0_FIRST=s` (starts with 's', not 'O'), `RESULT_TYPE=string`.

**`C:` bypass also fails:** WP's `is_serialized` doesn't check for `C:` (custom Serializable), so `maybe_serialize` wouldn't wrap a `C:10:...` payload. But the addon's own `is_serialized` also lacks `case 'C'`, so the unserialize at line 668 is never reached. **Not exploitable.**

**Code quality note:** The `unserialize()` calls on user-influenced data are real and dangerous. The defense is incidental (WP's `maybe_serialize` was not designed to prevent POI). A change in NF's submission storage (e.g., `$wpdb->insert` bypassing `maybe_serialize`) could make this exploitable. However, this is not a current vulnerability — the WP metadata API behavior is stable and well-established.

## Five-class coverage (round-level)
- **SQLi:** candidates 0 confirmed — heavily hunted in seriously-simple-stats (#6, all `%d`/integer-only) and modula (#9, `%d`).
- **RCE / POI / upload:** 1 POI **refuted** (ninja #2, `maybe_serialize` defense — see above); no RCE/upload anywhere.
- **SSRF / file read / LFI:** candidates 0 — telegram (#4) outbound host not attacker-influenced; blacklist-updater (#8) fetch URL hardcoded.
- **XSS (unauth/contributor):** 1 refuted (supsystic #7, varchar(16)); eventin (#3) contributor attribute-injection residual (bounded, core-dependent); no confirmed.
- **BAC / IDOR:** candidates 0 — modula (#9) missing-cap but nonce-gated (not B-type); telegram authed-AJAX admin-only; fewc/magic-coupon ownership/server-side-derived.

## Notes
- Round consumed ~1.06M subagent tokens (10 fan-out reads) + engine3 dynamic sessions on supsystic and ninja-signature POI.
- Two candidates refuted by engine3: supsystic XSS (varchar(16) column cap), ninja-signature POI (WP `maybe_serialize` defense). Both looked real in static analysis — engine3 prevented two over-claims.
- ninja-signature POI required a stub mu-plugin for the premium WP E-Signature core dependency (unavailable on wordpress.org). The stub was built to match the real plugin's custom-table API (raw `$wpdb`, no `maybe_serialize`), but the defense is upstream in WP's `update_post_meta`.

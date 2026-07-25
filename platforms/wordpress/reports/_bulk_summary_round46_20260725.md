# Round 46 — whole-directory (--all) + engine2 · 2 confirmed 0-days

- **Date:** 2026-07-25
- **Pool:** `pick_targets.py --count 30 --min 1000 --max 50000 --all --browse updated --random --seed 46`
  → 30/382 slugs (payment gateways, WooCommerce add-ons, an SSO plugin, classifieds, docs)
- **Recon:** engine0/1b/4 + **engine2 (semgrep) ON** — 124 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)** — 3 Confirmed · 119 manual-reviewed · 13 auto-FP spot-checked

## Outcome (first)

**Two confirmed, previously-unreported vulnerabilities — the first submittable findings since R38.**

| # | Plugin | Defect | Access | CVSS | Venue |
|---|---|---|---|---|---|
| 1 | `gdpr-compliant-recaptcha-for-all-forms` 5.0 (~2–4k) | `delete_message()` never verifies `search_nonce` and has no capability check; omitting `messages` takes an unscoped **DELETE-everything** branch | **Subscriber+** | **6.5** `AV:N/AC:L/PR:L/UI:N/C:N/I:H/A:N` | WPScan (primary) + Patchstack |
| 2 | `yith-woocommerce-product-add-ons` 4.32.0 (~20k) | `sortable_blocks`/`sortable_addons` are `nopriv`-registered with no capability check, gated only by a nonce the plugin prints into the **public** front-end script | **Unauthenticated** | **5.3** `AV:N/AC:L/PR:N/UI:N/C:N/I:L/A:N` | WPScan (Patchstack likely mVDP-only) |

Both are packaged in `poc/` (4 files each) with CVE due-diligence done: Patchstack lists only a **CSRF ≤ 4.1.1**
for the reCAPTCHA plugin and nothing above **SQLi ≤ 4.29.0 / BAC ≤ 4.2.0** for YITH — neither covers these defects.

## 1 — reCAPTCHA/anti-spam: Subscriber wipes every stored form submission

`includes/class-message-page.php`. The handler is registered for every logged-in user (`:27`), and its "gate"
(`:849-861`) only calls `isset()` on `search`, `search_nonce` and `messageType` — **`wp_verify_nonce()` is never
called on `search_nonce`, and there is no `current_user_can()`**. When `$_POST['messages']` is absent or decodes
to a falsy value, `:911` runs `DELETE FROM …recaptcha_gdpr_message_rgm WHERE rgm_type = %d` plus an orphan sweep
of the details table.

Dynamically confirmed: seeded 12 submissions across types 1–4 (+5 detail rows) → **0 rows** after four requests.
A control run with only `messageType=1` took type 1 from 3→0 while types 2/3/4 stayed at 3. The attacking account
was verified as a Subscriber (`user_can(id,'edit_pages') === false`) — it cannot even open the plugin's own screen,
which is registered with `edit_pages`.

**E-2 in action:** the response is `{"success":0,"error_message":"Multiple render action is invalid!"}` — a
rejection message emitted by the trailing `render_messages()` call *after* the DELETE committed. Judging by the
response body would have scored this a false positive.

The per-item delete path *is* nonce-gated (`:877`), and the plugin's own `class-analysis.php` handlers all check
`manage_options` — only the delete-all fallback was left open.

## 2 — YITH Product Add-Ons: unauthenticated reordering via a public nonce

`includes/class-yith-wapo-admin.php:116,118` register the admin sort handlers for `nopriv`. Their only gate is
`check_ajax_referer('addons-nonce')`, and `includes/class-yith-wapo-front.php:144` localizes that exact nonce into
the **public front script**. Confirmed with a cookie-less client: harvested the nonce from a logged-out GET of the
home page, then one POST moved a block from priority 3 to 0 (`Gift wrap → Engraving → Warranty` became
`Warranty → Gift wrap → Engraving`). Impact is honestly limited to display ordering, hence 5.3.

## Near-miss worth recording — YITH unauthenticated file upload that isn't (protocol E-1)

`wp_ajax_nopriv_yith_wapo_upload_file` → `ajax_upload_file()` has **no nonce and no capability check** of its own
and calls `wp_handle_upload()` with `test_form=false`; the plugin's file-type and size limits exist **only in
JavaScript** (`upload_allowed_file_types` / `upload_max_file_size` are localize values). It looks like a textbook
unauthenticated arbitrary upload. It is not: the `upload_dir` filter `modify_upload_images_dir()` dereferences
`YITH_WAPO_DOCUMENT_SAVE_DIR`/`_URL` (`class-yith-wapo-front.php:302-303`) — **constants that are never defined
anywhere in the free plugin** (premium-only). The lab run died with an uncaught `Error` at `:302` *before*
`wp_handle_upload()` moved anything, and the uploads directory stayed empty; `.php`/`.svg` were separately refused
by WP's mime allowlist. Reachable only in a configuration the free plugin never ships = **not a finding**.

## Notable clean results

- **`authorizer` (5k, SSO/LDAP/CAS/Google)** — reviewed in full despite a **surface score of 0** (protocol rule 3:
  a self-nominated high-risk target is reviewed regardless of recon). Every admin AJAX endpoint checks
  `current_user_can('create_users'|'manage_network_options')` **and** a nonce; the one `nopriv` endpoint only parks
  a token in the session, and `custom_authenticate_google()` verifies it with `$client->verifyIdToken()` plus the
  hosted-domain allowlist. Genuinely well built.
- **`another-wordpress-classifieds-plugin`** — `maybe_unserialize(base64_decode($_COOKIE[...]))` in
  `class-cookie-manager.php:35` is a perfect object-injection shape, but `AWPCP_CookieManager` is **never
  instantiated anywhere** — dead code. Its listing-media handlers are properly gated (per-listing nonce → ownership
  → `post_parent` match).
- **`cart-rest-api-for-woocommerce`** (33 `__return_true` routes) — the 7 semgrep `maybe_unserialize` hits all read
  a WooCommerce session row the DB already held; cart keys are `'t_' . md5(random_bytes(32))`.
- **`atum-stock-manager-for-woocommerce`** — its one `nopriv` endpoint (`atum_async_hooks`) runs attacker-supplied
  callbacks, but the nonce is created server-side inside the loopback request and never printed to any page, plus
  a matching user agent and a static-callback allow-list.

## Patterns (KB / toolkit)

- **`isset($_POST['nonce'])` is not a nonce check.** Finding 1 was invisible to engine4 as a *missing* guard because
  a nonce parameter *is* named and required — the check is simply never performed. Worth a rule: flag handlers that
  read a `*nonce*` parameter but never pass it to `wp_verify_nonce`/`check_ajax_referer`.
- **precision.py suppresses `vendor/` but not `jetpack_vendor/`** — all 11 jetpack-search candidates were Automattic's
  own vendored packages. Adding `jetpack_vendor/` (and similar `*_vendor/` forms) to the A1 path list would remove a
  whole plugin's noise.
- **The public-front-end nonce keeps producing real findings** (finding 2 here, `solace-extra` in R21). The inverse
  of the memory rule "an admin nonce printed on every admin page": a *front-end* nonce guarding a *nopriv admin*
  action is never authorization.
- Reconfirmed FP classes: WP magic quotes killing quoted-context SQLi (wp-auto-affiliate-links `aal_stats.php:327`,
  paymob — which additionally runs input through `htmlspecialchars(..., ENT_QUOTES)`), `file_get_contents('php://input')`
  (all 13 spot-checked auto-FPs), `fopen($_FILES[...]['tmp_name'])`, and admin-notice dismissal handlers.

## Lab hygiene

WooCommerce was installed to reach the YITH front-end code path and is left **installed but deactivated** (useful for
future WooCommerce-add-on rounds — most of this round's pool were Woo add-ons). Test rows in
`*_recaptcha_gdpr_*` / `*_yith_wapo_*`, the `rtsub` subscriber account, and all target plugins were removed/deactivated.
No `rt_*` mu-plugin was ever injected (the helpers live in `poc/` only). Active plugins: none.

## Cumulative

KB after round 46: **5,713 findings · 346 confirmed · 9,524 false positives.**

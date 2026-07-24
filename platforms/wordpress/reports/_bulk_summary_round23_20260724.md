# Round 23 — 5k–50k random sample diagnosis (gated protocol)

- **Date:** 2026-07-24
- **Pool:** 1,402 in-band (5,000 ≤ installs ≤ 50,000), unscanned → `random.sample(30)`
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep` — 58 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**

## Outcome (first)

- **1 NEW CONFIRMED finding — `piotnet-addons-for-elementor` v2.4.37 (~30,000 installs).**
  **Unauthenticated disclosure of non-public custom post types** via `pafe_posts_list`. CVSS ~5.3.
  PoC: `poc/wp_piotnet-addons-for-elementor_2.4.37_unauth-arbitrary-post-type-disclosure/`.
- **57 candidates → manual false positive**, each with a written reason in the KB.
- Venue: **WPScan** (`SENSITIVE DATA DISCLOSURE` / `Unauthenticated`). The role clears Patchstack's bar, but
  their 2026-06-01 rules explicitly reject "sensitive data exposure, enumeration … and similar low-impact
  information disclosures", so paid scope is unlikely.

## The finding

1. **`inc/ajax-posts-list.php:6-7`** — `pafe_posts_list` is registered for `wp_ajax_nopriv_`; its only gate is
   `wp_verify_nonce(..., 'pafe_free_nonce')`.
2. **`piotnet-addons-for-elementor.php:112-115`**, hooked at `:65` to
   **`elementor/frontend/after_register_scripts`** — a *front-end* hook — so
   `wp_localize_script('pafe-widget-free','pafe_js_data',['nonce'=>…])` prints the token on public pages. Any
   anonymous visitor reads it.
3. **`:14-27`** — `$_POST['post_type']` and `$_POST['posts_per_page']` go into `WP_Query` with no allow-list and
   no cap; only `post_status='publish'` is forced.
4. `WP_Query` **ignores `publicly_queryable` when the post type is named explicitly** — that flag only removes
   front-end URL routing. So published entries of non-public CPTs come back.

**Dynamically confirmed, fully anonymous.** Fixture: a CPT `rt_secret_entries` registered
`public=false, publicly_queryable=false` with three published records — the exact shape plugins use for form
entries, orders and licences.
- Control: anonymous `GET /?p=80&post_type=rt_secret_entries` → **HTTP 404**.
- Anonymous `GET /` → `pafe_js_data = {"nonce":"e623446573"}`.
- Anonymous `POST admin-ajax.php action=pafe_posts_list&post_type=rt_secret_entries&posts_per_page=-1&term_id=0`
  → **all three records**, titles (`Donor record: kim@example.test` — PII) **and** excerpts
  (`RT-PAFE-LEAK-PROOF CARD_LAST4=4242 AMOUNT=250000`, phone numbers).
- Control: same request without the nonce → `Nonce verification failed.`, no data.

**Contrast proving omission:** the sibling handler `pafe_product_tabs` (`inc/ajax-product-tab.php`) hardcodes
`post_type => 'product'` and `post_status => 'publish'`. Same author, same file pattern, correctly written.

**Honest scope:** `post_status` is pinned to `publish`, so drafts and private posts are **not** exposed. How bad
this is on a given site depends on whether that site keeps sensitive records in a non-public CPT with status
`publish` — very common, but a property of the site, not the plugin. Not claimed as a fixed high impact.

## A near-miss that would have been a false negative

The first exploit attempt returned an **empty** result and looked like the access control was working. It was
not. `$term_id` defaults to `''`, and the handler does `if ($term_id != 0)` — in **PHP 8, `'' != 0` is TRUE**, so
a broken `tax_query` with an empty taxonomy is always appended and the query matches nothing. Sending
`term_id=0` removes it and the dump works.

Recorded in the KB, the submit pack, the PoC and VERIFY.md, because "the exploit returned nothing" is exactly the
observation that gets a real finding filed as FP. This is the same lesson as protocol **E-2** (judge by state,
not by the shape of one response), in a new disguise.

## Tiering (all 30 assigned)

- **T1 (full read, 5):** `wp-editor` (surface 48.5), `easy-paypal-donation` (34.5), `instagram-slider-widget` (7.5),
  `piotnet-addons-for-elementor` (6.0), `wp-letsencrypt-ssl` (6.0)
- **T2 (flow-slice, 5):** `header-footer-builder-for-elementor`, `notificationx`, `ba-book-everything`,
  `login-or-logout-menu-item`, `wplegalpages`
- **T3 (recon + spot-check, 20):** all auto-suppressed.

Note the confirmed finding came from the **4th-ranked** T1 plugin, not the top-scoring one. Surface score orders
the reading queue; it does not predict which plugin is vulnerable.

## Two vendor-hardening bugs worth reporting, but NOT vulnerabilities at our boundary

Both in `wp-editor` 1.2.9.3, which is administrator-only by design (`edit_themes` / `edit_plugins`, and disabled
outright by `DISALLOW_FILE_EDIT`):

- **`classes/WPEditorBrowser.php:398` — operator-precedence bug.**
  `allowed_files(...) && ( $type=='theme' && … ) || ( $type=='plugin' && … )` parses as `(A && B) || C`, so the
  `allowed_files()` extension check is **skipped entirely on the plugin branch**.
- **`classes/WPEditorAjax.php` `save_settings()` — nonce but no capability check.** Its allow-list includes
  `admin_page_roles`, which is stored **serialized** and later `unserialize()`d, so it would be privilege
  escalation plus object injection *if the nonce were reachable below admin*. It is not: all four accepted
  nonces are printed in `views/OLDsettings.php`, rendered only by the settings page whose capability is
  `$page_roles['settings']`, defaulting to `manage_options`. **Re-check if the vendor widens where those nonces
  are printed** — this is one enqueue mistake away from the solace-extra pattern of round 21.

## Why the 57 were FP (representative)

- **Administrator-only by design (wp-editor ×22):** a theme/plugin file editor gated on `edit_themes`/`edit_plugins`.
- **Correctly implemented payment verification (easy-paypal-donation Ipn.php):** the IPN handler posts the raw
  body back to PayPal with `cmd=_notify-validate` over verified TLS and records the donation only on `VERIFIED`.
  This is the check that is usually missing; here it is present.
- **By-design anonymous checkout (easy-paypal-donation PpcpController ×9, Stripe ×2):** `nopriv` because donors
  are not logged in; settlement is validated server-side by PayPal/Stripe, and a donor-chosen amount is the feature.
- **Admin screens (easy-paypal-donation button builder ×7, wplegalpages, header-footer-builder, ba-book-everything
  order admin, wp-letsencrypt-ssl le_ajax ×2):** rendered inside capability-gated pages.
- **Vendored SDK (wp-letsencrypt-ssl freemius ×2):** recurring FP class.
- **Admin-notice dismissal only (notificationx):** impact nil.
- **Public-by-design output (instagram-slider-widget, login-or-logout-menu-item, ba-book-everything widgets/captcha).**

## Lab hygiene

Fixture CPT and its records purged (verified 0 rows remain — note `wp post delete` cannot touch posts whose type
is unregistered, so the type had to be re-registered briefly), fixture and cleanup mu-plugins removed,
`piotnet-addons-for-elementor` and `elementor` deactivated, plugin directory deleted. `active_plugins` matches the
baseline, theme `twentytwentyfive`, front-end HTTP 200. **Left in place deliberately:**
`rt_solace_authz_verify_helper.php` (the live helper for the round-21 solace PoC).

## Cumulative

KB after round 23: **5,697 findings · 339 confirmed · 4,553 false positives.** ~540 plugins across rounds 6–23.

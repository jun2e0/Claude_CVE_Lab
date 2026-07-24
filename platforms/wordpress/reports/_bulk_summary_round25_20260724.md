# Round 25 — 5k–50k random sample diagnosis (gated protocol)

- **Date:** 2026-07-24
- **Pool:** 1,341 in-band (5,000 ≤ installs ≤ 50,000), unscanned → `random.sample(30)`
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep` — **110 candidates** (the round's high, driven by
  `booking-package`)
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**

## Outcome (first)

- **0 confirmed findings this round.** All 110 candidates resolved to false positive after tracing — done by
  reading, no lab needed. Second quiet round in a row (24, 25); the constant is that the top surface-score
  plugins looked alarming and were clean once traced.

## The four T1 tops, and why each is clean

### `booking-package` v1.7.22 — surface 107.0, 44 SQLi candidates → all FP
The scariest-looking target of the session (a booking plugin with a public nopriv dispatcher and 44 flagged SQL
sinks) is actually **consistently parameterized**. Traced from the unauthenticated front-end dispatcher
`requestAjaxFrontEnd($mode)`:
- `getReservationData` reads `$_POST['accountKey']` raw, but `getCalendarAccount()` binds it with
  `$wpdb->prepare(… WHERE key = %d)`.
- `serachCoupons` binds `$_POST['couponID']` with `prepare(… id = %s)`.
- The **un-prepared** `$wpdb->query()` sites are all fixed identifiers — `LOCK TABLES` / `START TRANSACTION` /
  `SELECT * FROM $table_name` where `$table_name = $wpdb->prefix.'booking_package_*'` (a constant).
- The concatenated WHERE clauses (`get_users` `:1234`) use fixed literals with `%s` placeholders; `:6613`'s
  `$visitorStatus` is a literal and `$targetSchedules` is built from `intval()`'d DB keys — and that block only
  runs when `$public == false`, which the unauth path never is.
- `:3811`'s `UPDATE … SET accountKey = $accountKey` concat is inside an admin-only DB-import routine.

Its custom front-end nonce is `wp_hash`-keyed on `wp_salt` (unforgeable) and printed on the public booking page —
a correct anti-CSRF token for a public form, not an authz barrier; the write modes check ownership
(`current_member_id == $_POST['user_id']`). A genuinely well-built plugin.

### `sellkit` v2.5.0 — surface 38.0, arbitrary-post-deletion handler → admin-gated
`sellkit_post_remove` does `wp_delete_post($_POST['post_id'])` with **no capability or ownership check** — but
its only gate, the `'sellkit'` nonce, is minted solely by `get_localize_data()` on the Sellkit builder admin
screens, registered with `add_submenu_page(..., 'edit_theme_options', ...)` = administrator. A low-priv user
cannot load `?page=sellkit-*`, so cannot obtain the nonce. I specifically checked the frontend path: the funnel
front-end script uses a **different** `get_localize_data()` (Funnel class, line 250) that returns **no nonce**.
Admin-only → an admin can delete posts anyway. FP.

### `microthemer` v7.5.3.9 — surface 33.0, `call_user_func_array` RCE → admin-authored
`Logic.php:437` `call_user_func_array($functionName, $parameters)` evaluates the plugin's conditional-display
statements (`!is_page(20)`). Those strings are **authored by an administrator** in the `edit_theme_options`
Microthemer UI, and the public AJAX (`AjaxPublic::processPublicAjax`) only handles `lazy_ids` → a parameterized
`micro_content` query, never reaching the evaluator. Admin→self code execution is not a privilege boundary.
**Vendor-hardening note:** there is no function allow-list before the call, so an admin-authored condition can
call any function — worth restricting to the intended `is_*/has_*` conditionals, but not a vulnerability here.

### `page-builder-add` v1.5.3.7 — surface 30.5, unauth form handlers → by-design public
`ulpb_subscribeForm_data` / `formBuilderEmail` / `mailchimp` / `cta_click_conversion_record` are the intended
anonymous opt-in/form endpoints: each verifies a front-end nonce and sanitizes inputs
(`htmlspecialchars` / `FILTER_SANITIZE_EMAIL`), reading form config from the post's `ULPB_DATA` meta. Contact-form
class. FP.

## Tiering (all 30 assigned)

- **T1 (full read, 5):** `booking-package` (107.0), `sellkit` (38.0), `microthemer` (33.0),
  `page-builder-add` (30.5), `quick-adsense` (6.0)
- **T2 (flow-slice, 6):** `hootkit`, `website-llms-txt`, `counter-number-showcase`, `wp-extended-search`,
  `wpzoom-portfolio`, `custom-field-template`
- **T3 (recon + spot-check, 19):** all auto-suppressed.

## Why the 110 were FP (representative classes)

- **Parameterized SQL / fixed-identifier concatenation (booking-package ×44+6):** `$wpdb->prepare` with `%d`/`%s`,
  or `$table_name = $wpdb->prefix.'const'`. The surface score counted every `$wpdb` sink; none takes tainted
  input into an un-prepared query.
- **Admin-only design tools (microthemer ×17 `edit_theme_options`, sellkit builder ×10 `edit_theme_options`,
  hootkit, wpzoom-portfolio, custom-field-template):** the gating nonce/page requires administrator.
- **By-design public endpoints (page-builder-add opt-in forms ×11, sellkit smart-coupon check, booking-package
  booking flow, quick-adsense ad-click counter, website-llms-txt public sitemap):** the anonymous caller is the
  intended user; inputs are nonce-gated and sanitized.
- **Admin-notice dismissal only (sellkit ×2, wp-extended-search, counter-number-showcase):** nil impact.
- **Elementor-editor-gated (sellkit file-uploader):** requires Elementor editing access (edit_posts), which can
  upload media already.

## Two vendor-hardening notes (not vulnerabilities at our boundary)

- **microthemer `Logic.php:437`** — `call_user_func_array` on parsed conditional strings has no function
  allow-list. Admin-authored today; would become dangerous if the plugin ever let a lower role author or inject
  those conditions.
- **booking-package** — the plugin is well-parameterized, but its custom nonce/session model and the sheer
  number of nopriv write modes make it a plugin to re-scan on every version bump; a single future
  `$wpdb->query("… $userinput …")` would be unauth SQLi given the public dispatcher.

## Lab hygiene

No lab changes this round — the entire round was resolved by code review (no plugin was installed or run). The
lab remains at its baseline; `rt_solace_authz_verify_helper.php` (round-21 solace PoC helper) is the only
mu-plugin present, left deliberately.

## Cumulative

KB after round 25: **5,697 findings · 339 confirmed · 4,804 false positives.** ~600 plugins across rounds 6–25.
Rounds 21–23 produced one confirmed finding each; 24 and 25 produced none. The plugins that top the surface
score are not the ones that turn out vulnerable — score orders the reading queue, and the manual "is the gating
nonce reachable below admin / is the input actually prepared" check is what closes 110 look-alikes.

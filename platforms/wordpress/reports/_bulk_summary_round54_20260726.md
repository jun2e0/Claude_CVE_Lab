# Round 54 — standard pool (recently-updated / random) + engine2 · 0 confirmed

- **Date:** 2026-07-26
- **Pool:** `pick_targets.py --count 30 --min 1000 --max 50000 --all --browse updated --random --seed 54`
- **Recon:** engine0 / 1b / 4 + **engine2 (semgrep) ON** — 67 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0, CVE-DD=0)**
  — 0 Confirmed · 67 manual-reviewed FP · 0 kept · 31 auto-FP spot-checked

## Outcome (first)

**No submittable vulnerability.** A good draw on paper — an LMS, a POS/app backend, gift cards, serial
keys and three payment gateways — but every promising lead held up under examination. The round's
value is one **dynamically disproved** hypothesis that I expect to keep re-generating, now written
into the protocol as **G-5**.

## My own error, and the fix

I wrote the slug list with PowerShell `Set-Content -Encoding utf8`, which on PS 5.1 emits a **BOM**.
That corrupted slug #1 and `woo-product-attachment` 404'd out of the run. CLAUDE.md already warns about
BOM-emitting redirection in this environment and I walked into it anyway. Stripped the BOM and scanned
that plugin separately (sequentially, not in parallel): 0 candidates, 26 vendor-suppressed. Coverage
for the round is complete — the gate counts 30 plugins, not 29.

## The disproved lead: mlsimport (surface 23.0)

The setup looked ideal:

- `mlsimport_save_account` persists the **MLS SaaS username and password** into an option and checks
  only `check_ajax_referer('mlsimport_onboarding_nonce','security')` — no capability. Four sibling
  handlers (`_save_mls_data`, `_test_account_connection`, `_test_mls_connection`, `_run_test_import`)
  are the same. The plugin's own docblocks say *"performs no capability"*.
- The nonce is localized by an `admin_enqueue_scripts` callback whose only gate is
  `if ( ! isset($_GET['page']) || 'mlsimport-onboarding' !== $_GET['page'] ) return;` — **no screen
  test, no capability test**, with a comment explaining the author deliberately dropped the `$hook`
  comparison.

So: a Subscriber loads `wp-admin/index.php?page=mlsimport-onboarding`, the callback fires on the
dashboard, and the admin nonce is printed into a page they can read. That is the documented inversion
of the nonce-gated-admin-AJAX false-positive class, and it would have been a clean Subscriber →
credential-overwrite finding.

**It does not work.** Tested with a real Subscriber account against three entry points:

| URL | result |
|---|---|
| `index.php?page=mlsimport-onboarding` | 2567 B — *"Sorry, you are not allowed to access this page."* |
| `profile.php?page=mlsimport-onboarding` | same |
| `admin.php?page=mlsimport-onboarding` | same |

`wp-admin/admin.php` (which `index.php` and `profile.php` both include) resolves `$_GET['page']` into
`$plugin_page` and **403s on the `$_registered_pages` lookup before `admin_enqueue_scripts` ever
runs**; `add_submenu_page` never registered the wizard for that user because it is declared with
`manage_options`.

**Recorded as protocol G-5**, because this hypothesis will keep arising: the `$_GET['page']`-only
enqueue guard is *not* a nonce-leak vector, and the correct next step is to read the
`add_submenu_page`/`add_menu_page` capability argument immediately. The genuine inversion cases
(R52 `wp-ecommerce-paypal` via `wp_enqueue_scripts`, miniorange via `admin_notices`) are the ones that
localize or echo with **no page branch at all**.

## Chased and disproved

- **`masterstudy-lms` 3.7.38** (surface 41.5, round's largest) — read both historically dangerous
  paths in full. `stm_lms_fast_register` calls `wp_create_user($username,$password,$email)` with **no
  role argument**, closing the privilege-escalation class this plugin is known for.
  `stm_lms_change_avatar` builds its destination as `pathinfo($name, PATHINFO_EXTENSION)` with no
  `wp_check_filetype` and writes into a web-readable uploads directory — I initially read the write
  before the guard and thought it was arbitrary upload. It is not: `Validation::is_valid()` enforces
  `extension,png;jpg;jpeg` above it, **using the same `pathinfo()` extraction as the write**, so there
  is no validator/writer mismatch. `stm_lms_ajax_add_feedback` truly has neither nonce nor capability,
  but only sets a boolean option that hides a feedback button.
- **`hippoo`** — public `permission_callback => '__return_true'` token provisioning
  (`wc/token/get` → `save_callback/{id}` → `show/{id}`). `save_callback` will store an attacker's
  `consumer_key`/`consumer_secret`, but the transient is read **only** by `show_token` and consumed
  nowhere else, so it round-trips to the attacker with no effect; a real token's id is
  `md5(microtime().wp_rand())`. The legacy file fallback sits in `uploads/hippoo/tmp/` with no
  `.htaccess`, but 32-hex filenames are not enumerable without directory listing.
- **`yith-woocommerce-gift-cards`** — the `nopriv`-registered `save_email_settings` /
  `save_mail_status` check a nonce **and** `manage_woocommerce`. `ywgc_apply_gift_card_code` is the
  R53 oracle shape, but the default code pattern yields 16 hex characters (~64 bits) from
  `sha1(uniqid(wp_rand()))` — not brute-forceable at defaults.
- **`merchant`** — `ajax_search_callback` is `nopriv` and is structurally R52's confirmed RAEL finding,
  except `post_type` and `post_status` are **hardcoded**; the caller controls only `s`/paging/ordering,
  and `orderby` is filtered by WP_Query's own allowlist. The correctly-written version of that pattern.
- **`wc-serial-numbers`** — `search_orders` / `search_customers` both gate on `manage_woocommerce`.
- **`wp-ever-accounting`** — clean F-1 result: every AJAX handler pairs `check_ajax_referer` with a
  `current_user_can`, except `handle_json_search`. Its nonce is only localized on screens gated by the
  custom `read_accounting` capability, so the gap is defence-in-depth, not exploitable.
- **`slider-hero`** — all five `qchero_*` branches of the `nopriv` dispatcher check a per-slider nonce
  and none checks a capability, but every nonce is minted inside the `$hook == main_page` block of a
  `manage_options` menu.
- **`myagileprivacy`** — the five `nopriv` handlers are gated by `hash_equals` against
  `hash_hmac('sha256','map_api_v1', AUTH_KEY.AUTH_SALT)`.
- Also cleared: `woocommerce-gateway-amazon-payments-advanced`, `alma-gateway-for-woocommerce`,
  `conekta-payment-gateway`, `weglot`, `skt-addons-for-elementor`, `music-player-for-woocommerce`,
  `countdown-for-the-events-calendar`, and the remaining T3 plugins.

## Note on yield

Zero confirmed across 67 candidates, on a target list that was unusually rich in payment and identity
code. Two of the three "this is it" moments this round (masterstudy avatar upload, mlsimport nonce
leak) collapsed only because I read the guard sitting immediately above the sink, or actually sent the
request. That is the intended failure mode, not a wasted round.

## Hygiene

Test Subscriber deleted, `mlsimport` deactivated and removed, all plugins deactivated.

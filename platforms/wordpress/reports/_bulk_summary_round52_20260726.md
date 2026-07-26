# Round 52 — standard pool (recently-updated / random) + engine2 · 2 confirmed

- **Date:** 2026-07-26
- **Pool:** `pick_targets.py --count 30 --min 1000 --max 50000 --all --browse updated --random --seed 52`
- **Recon:** engine0 / 1b / 4 + **engine2 (semgrep) ON** — 55 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0, CVE-DD=0)**
  — 2 Confirmed · 53 manual-reviewed FP · 0 kept · 4 auto-FP spot-checked

## Outcome (first)

**Two submittable findings, both unauthenticated, both found by manual review — neither was produced
by any automated engine.**

| # | Plugin | Defect | CVSS 3.1 | Venue |
|---|---|---|---|---|
| 1 | `responsive-addons-for-elementor` 2.2.2 | Unauth disclosure of private/draft/pending WooCommerce products via caller-controlled `WP_Query` args | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` **5.3** | **WPScan** (`SENSITIVE DATA DISCLOSURE`) |
| 2 | `wp-ecommerce-paypal` 2.0.5 | Unauth payment-amount manipulation — charged price read from the request, stored button price never consulted | `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N` **7.5** | **WPScan** (`BYPASS`) |

Both PoC packages are in `poc/` (gitignored) and both `poc.py` scripts were run standalone to
completion against the local lab.

## The round's actual lesson: the same public-nonce shape, twice

Both findings are the **same structural mistake**, in two unrelated plugins:

> a `wp_ajax_nopriv_` handler guarded by `wp_verify_nonce()` alone, where the plugin itself prints
> that nonce into public page HTML.

- RAEL puts it on the Load More button as `data-nonce`, next to `data-page-id`, `data-widget-id`,
  `data-template` and `data-args` — the entire request, pre-assembled, for an anonymous visitor.
- wp-ecommerce-paypal localizes it onto **every** front-end page via `wp_enqueue_scripts`.

For a logged-out user a WP nonce binds only to user ID 0 and an empty session token, so one visitor's
scraped token works for every other. This is protocol **G-2**, and it is now the single highest-yield
pattern this project has: check where a nonce is *minted*, not merely that one is *checked*.

## 1. responsive-addons-for-elementor 2.2.2 — unauth unpublished-product disclosure

`Helper::ajax_load_more()` (`helper/class-helper.php:799`), registered `nopriv`:

```php
parse_str( sanitize_text_field( wp_unslash( $_POST['args'] ) ), $args );
...
$query = new \WP_Query( $args );
```

No key allowlist, no `post_status` constraint. `WP_Query` only applies the author restriction when
`perm` is set, so `post_status=private` from a logged-out caller returns unpublished posts.

**Dynamically confirmed.** Anonymous GET → `data-nonce="716baa2ec6"`; anonymous POST with
`post_status=private|draft|pending` → `SECRET-UNRELEASED-PRODUCT-R52`, `DRAFT-SECRET-R52`,
`PENDING-SECRET-R52`.

**Scope bounded honestly rather than inflated.** The only reachable template calls `wc_get_product()`,
so `post_type=post&post_status=private` returns nothing — the disclosure is **WooCommerce products
only** (title, permalink, image, price HTML). The post-rendering templates would leak ordinary posts
but use `$this` inside a **static** includer and fatal instead. Traversal out of the skins directory is
blocked by `sanitize_file_name` + `realpath` + prefix check — verified, not assumed.

**CVE due diligence went to full depth and mattered.** The quick check raised CVE-2025-69363 (CWE-862,
≤ 2.0.8). I downloaded 2.0.8 and read it: `ajax_load_more` is **identical** there, so the vendor's fix
never touched it. What that fix added (13 → 22 `current_user_can` sites) is in
`ext/class-rael-duplicator.php` and the admin-settings class, plus removal of
`wp_ajax_nopriv_rael_save_duplicator_settings` — matching 69363's *authenticated* PR:L/C:H profile,
not this PR:N/C:L read. Verdict recorded as **`new` at source depth**.

## 2. wp-ecommerce-paypal 2.0.5 — unauth payment-amount manipulation

The authoritative price lives in post meta `wpplugin_paypal_button_price`
(`shortcode_manager.php:268`). **Neither checkout handler ever reads it.**
`wpecpp_ppcp_order_create_ajax()` uses `floatval($_POST['price'])`; the Stripe twin uses
`parse_str($_POST['data'])['amount']`. There is no IPN, no webhook and no post-payment reconciliation
anywhere in the plugin.

**Confirmed without touching third-party infrastructure.** The vendor relay (`wpplugin.org`), PayPal
and Stripe are other people's production systems and were never contacted. A local mu-plugin
short-circuited `pre_http_request` and recorded what the site *would* have sent:

```
BODY: {"env":"live","seller_id":null,"items":[{"name":"Premium Course","price":0.01,"quantity":1}],...}
```

— price **0.01** for a button priced **99.00**.

**Two honesty caveats carried into the submission, not buried:**
- Only the **PayPal** path was reproduced. The Stripe handler bails at the
  `wpecpp_stripe_account_data()` empty check *before* the amount is used, so with no connected Stripe
  account it cannot be driven to the sink — that half is **static analysis only**.
- Whether the vendor relay re-validates the amount is **inferred, not measured**. It receives only
  `seller_id` and the item array and has no knowledge of the configured price, so it cannot
  meaningfully validate — but that is reasoning from request shape, and the submission says so.
- CVSS `I:H` (7.5) is arguable; a reviewer could justify `I:L` (5.3) since impact is confined to
  merchant payment integrity. Recorded with that stated.

## Chased and disproved

- **`sugar-calendar-lite` 3.12.1** — `Connect::process()` is `nopriv` and installs a plugin, the exact
  Awesome-Motive shape that has produced real bugs. Hardened: OTH compared with `hash_equals` against
  `hash_hmac('sha512', stored_option, wp_salt())`, option created only by an `install_plugins`-capable
  admin and deleted on first use, and since 3.11.1 an install-URL **host allowlist**. Not crossable.
- **`miniorange-login-…` 7.0.0** — an OAuth login plugin, so read closely. The callback flow is
  visibly post-patch (an email cross-check whose own comment says *"This used to run only for
  administrators"*). Two handlers do lack capability checks and one, `test_api_security`, **is** reachable
  by a Subscriber (its nonce is printed by `admin_notices` on the `dashboard` screen, which Subscribers
  can load — the inversion this project keeps hitting). Impact is still negligible: it probes the
  site's own REST endpoints and stores a derived, non-attacker-controlled verdict, cached 5 minutes.
  Recorded, not filed. The neighbouring `install_and_activate_rest_api_free` *is* properly
  `manage_options`-gated.
- **`wp-responsive-thumbnail-slider` 1.0** — genuine `"WHERE id=$id"` string-interpolated SQLi from
  `$_GET['id']`, but every entry point is an admin menu page registered with capability
  `'administrator'`; no AJAX/admin-post/REST/shortcode path reaches it. Admin-only.
- **`hezarfen-for-woocommerce` 2.14.2** — `api/get-mahalle-data.php` is directly web-accessible and
  defines its own `ABSPATH`, feeding `$_GET` into a `require "...tr-neighborhood-$city_plate_number.php"`.
  Looked like LFI; `check_city_plate_number()` pins the value to exactly 4 chars, `TR` prefix, 2 numeric
  chars — no slash, no traversal, fixed length. Properly bounded.
- **`simple-revision-control` 2.2.5** — `action_ajax_delete_revisions()` has **no** capability check and
  mass-deletes revisions site-wide for a caller-supplied post type. Destructive if reachable; it is not,
  because its nonce is minted only on the capability-gated iworks options screen. Flagged in the KB: if
  that screen's capability is loosened this becomes immediate.
- **RAEL's sibling handler** `ajax_rael_products_pagination_product()` has the identical
  `parse_str` → `WP_Query` shape **and** a nonce that appears on every products widget wrapper `<div>`
  — easier to reach than the one I confirmed. It is currently **dead on PHP 8**: `sanitize_text_field()`
  flattens the `template` array to `''`, so `$template['name']` throws
  `TypeError: Cannot access offset of type string on string` (helper/class-helper.php:1036) before the
  query. Verified by request (HTTP 500 for array, string, and omitted `template`), not assumed. Flagged
  in the submission as must-fix-too.
- Two engine pattern artifacts worth remembering: `tag-groups` "LFI" at `class.rest_api.php:468` is the
  **array key** `$args['include']`, and `sugar-calendar-lite` "XSS" at `print.php:23` is the **string
  literal** `'print' !== $_GET['sc_et_action']`.
- Also cleared: `colissimo` (capability-gated CSV import; `renderPartial` with literal template names),
  `logo-carousel-free` / `spectra-blocks` (`call_user_func` on internally-configured, `is_callable`-checked
  callbacks), `split-test-for-elementor` (redirect target from stored test config), `wp-dark-mode`
  (share counter; and its `nopriv` twin is registered as `wp_ajax_no_priv_…` — a typo, so dead),
  `tag-groups`, `loan-calculator-wp`, `vigia`, plus the 15 T3 plugins.

## Hygiene

Test page and all `*-SECRET-R52` products deleted, payment button and `wpecpp_free_options` removed,
`rt_wpecpp_intercept.php` mu-plugin and its log deleted, `WP_DEBUG` reverted, all plugins deactivated.

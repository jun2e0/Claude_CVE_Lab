# Round 26 — 5k–50k random sample diagnosis (gated protocol)

- **Date:** 2026-07-24
- **Pool:** 1,311 in-band (5,000 ≤ installs ≤ 50,000), unscanned → `random.sample(30)`
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep` — 38 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**

## Outcome (first)

- **1 NEW CONFIRMED finding — `quick-adsense-reloaded` (Quick AdSense Reloaded) v3.0.4, ~20,000 installs.**
  **Payment bypass in the ad-selling feature** — an ad-buy order is marked `paid` without any payment. CVSS ~6.5.
  PoC: `poc/wp_quick-adsense-reloaded_3.0.4_unauth-payment-bypass-ad-selling/`.
- **37 candidates → manual false positive**, each with a written reason in the KB.
- Venue: **WPScan** (`BYPASS` / `Subscriber`). Patchstack lists payment bypass under "Not processed outside the
  mVDP program" → out of paid scope.

## The finding

`quads_authorize_payment_success()` (`includes/ad-selling-helper.php:173`, hooked to `init`) marks an ad-buy
order `payment_status = 'paid'` based **only** on the client-controlled `$_GET['status'] == 'success'` return
URL (plus `refId`/`user_id`/`ad_slot_id` and a `quads_submit_ad_buy_form_success` nonce, and a
`$current_user_id == $user_id` check). It **never contacts the payment gateway, never checks the amount, never
confirms a transaction.**

The kicker: the plugin **hands the buyer that exact success URL — with a valid nonce — in the buy-form response,
before payment**. It is built for **Stripe** (`:2322`), **Paystack** (`:2373`) and **Authorize.net**
(`:2611`/`:2168`). Only **PayPal** is safe: it verifies via a server-to-server IPN, and its return URL carries
only `status=success` without the required parameters. The ad-selling feature is **enabled by default**
(`quads_settings['sellable_ads']` defaults to `true`), and its public `[quads_buy_form]` **auto-registers
anonymous buyers as subscribers** (`wp_create_user` + `wp_signon`), so the whole chain starts unauthenticated.

**Dynamically confirmed, end to end.** With the plugin's own table/fixture (subscriber `rtadbuyer26`, an ad slot,
a `pending` order):
- logged in as the subscriber, obtained the success nonce the plugin issues to the buyer;
- GET `/?status=success&ad_slot_id=85&refId=1&user_id=28&security=<nonce>` with **no payment** → order 1 flipped
  `pending` → **`paid`** (the `payment_response` was overwritten, discarding `expected_amount`);
- **differential control:** a fresh order hit with `security=deadbeef` stayed `pending`; the same URL with the
  valid nonce flipped it to `paid`. So the nonce is the sole gate — and the plugin gives it to the buyer.

**Impact:** obtain paid ad placements for free (business-logic / financial-integrity bypass). The ad still awaits
admin approval, but the admin sees "paid" and approves.

**0-day status (checked 2026-07-24).** The current latest release on wordpress.org is **3.0.4** (updated 2026-06-12) and the bug was confirmed **in 3.0.4**, so it is present in the latest patched version. It is distinct from the plugin's disclosed vulns: **CVE-2026-42744** (Improper Validation of Specified Quantity / hidden-field manipulation, n/a-3.0.2, fixed in 3.0.3) is a different vector, and the recent Missing-Authorization / Unauthenticated-Information-Exposure advisories are already fixed in 3.0.3/3.0.4. No public advisory lists this `$_GET['status']=='success'` payment-success bypass as of this date. **Caveat:** the ad-selling feature is under very active disclosure (5+ advisories May-Jun 2026), so before any submission the human must re-check the newest advisories and confirm this is not a bypass/incomplete-fix of a recent Missing-Auth patch. Treated as an unpatched 0-day -> responsible disclosure (vendor first); poc/ stays off GitHub.

**Honest scope:** requires a Stripe/Paystack/Authorize.net gateway (PayPal is safe) and the ad-selling feature
(default on). CVSS scored `PR:L` (Subscriber) because the confirmed path uses the auto-registered buyer account.

Also present but **by-design / lower value** (recorded under the same finding, not packaged separately): the
buy-form does unauth `wp_create_user` (subscriber — bypasses `users_can_register`, but it's the feature's intended
buyer registration) and an unauth `wp_handle_upload` restricted to default mime types (no `.php`). The price is
server-computed and the order `INSERT` is parameterized — no price manipulation or SQLi.

## A KB-tooling bug I hit and fixed (worth noting)

My round-close script marked false positives **by (target, file)**, looping until no shard remained at that
file. Because the confirmed finding and the by-design FPs live in the **same file**
(`includes/ad-selling-helper.php`), the loop swept the just-confirmed `:173` finding into `failed` too. Caught it
on the post-close count (confirmed stayed 339), read it out of `failed`, and restored it to `Confirmed` (340).
**Lesson for the closure helper: never FP-by-file when a confirmed finding shares that file — FP by
(target, file, line), excluding confirmed lines.**

## The other T1 leads, and why they're clean

- **`flexible-elementor-panel`** — `fep_reset_options`/`fep_get_options` are `wp_ajax_nopriv_` and delete/read the
  plugin's own options with only a nonce, but `fep-nonce-admin` is enqueued solely on the FEP settings page
  (`load-{page}` → `manage_options`). Admin-only. **Landmine:** remove the nopriv registrations — if that nonce
  is ever printed below admin, `delete_row_sql` becomes an unauthenticated options wipe.
- **`soliloquy-lite`** — `soliloquy_init_sliders` (nopriv) is the by-design public slider render; the rest are
  admin-notice dismissals.
- **`wp-full-stripe-free`** — the Stripe checkout is validated server-side by Stripe.

## Tiering (all 30 assigned)

- **T1 (full read, 5):** `quick-adsense-reloaded` (surface 20.5), `soliloquy-lite` (18.0),
  `beaf-before-and-after-gallery` (12.0), `flexible-elementor-panel` (9.0), `template-events-calendar` (8.0)
- **T2 (flow-slice, 5):** `wp-full-stripe-free`, `blockspare`, `clp-varnish-cache`,
  `stop-spammer-registrations-plugin`, `wp-fullcalendar`
- **T3 (recon + spot-check, 20):** all auto-suppressed.

## Why the 37 were FP (representative)

- **By-design public endpoints (soliloquy slider render, wp-fullcalendar feed, blockspare pagination, stop-spammer
  challenge, the quick-adsense ad-buy registration/upload):** the anonymous caller is the intended user.
- **Admin-gated / admin-notice-dismiss (flexible-elementor-panel, beaf, soliloquy notices, wp-full-stripe admin,
  quick-adsense setup):** nonce minted only on capability-gated screens, or nil-impact dismissals.
- **Vendored framework (template-events-calendar CodeStar ×2):** recurring FP class.
- **Configured-host, not attacker-host (clp-varnish-cache purge):** SSRF to the site's own Varnish.

## Lab hygiene

Ad slots and buyer `rtadbuyer26` deleted, `quads_adbuy_data` table dropped, temp setup/nonce mu-plugins removed,
`quick-adsense-reloaded` deactivated and its directory deleted, no orphaned posts remain. `active_plugins`
matches the baseline; front-end HTTP 200. **Left in place deliberately:** `rt_solace_authz_verify_helper.php`
(round-21 solace PoC helper).

## Cumulative

KB after round 26: **5,697 findings · 340 confirmed · 4,873 false positives.** ~630 plugins across rounds 6–26.
The round-26 finding is a business-logic/payment class we hadn't seen confirmed before — surfaced because the
`unauth=` triage bonus pulled quick-adsense's nopriv ad-selling surface into T1.

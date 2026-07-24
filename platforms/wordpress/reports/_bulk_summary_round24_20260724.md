# Round 24 — 5k–50k random sample diagnosis (gated protocol)

- **Date:** 2026-07-24
- **Pool:** 1,371 in-band (5,000 ≤ installs ≤ 50,000), unscanned → `random.sample(30)`
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep` — 54 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**

## Outcome (first)

- **0 dynamically-confirmed findings this round.** Honest result — not every round yields one.
- **1 code-verified LOW finding, kept open, Pro-gated, not reproducible on the free build:** `cozy-addons`
  wishlist IDOR (below).
- **1 admin-gated near-miss worth flagging to the vendor as a landmine:** `cozy-addons` plugin-rollback chain,
  which is an unauthenticated-RCE *shape* saved only by an admin-only nonce (below).
- **54 candidates → manual false positive**, each with a written reason in the KB.

## The one that looked like unauth RCE — and why it isn't (today)

`cozy-addons` registers two handlers for **both** `wp_ajax_` and `wp_ajax_nopriv_`, with **no capability check**:

- `cozy_addons_download_plugin_rollback_version_callback` — `download_url($_POST['downloadURL'])`, returns the
  local temp path.
- `cozy_addons_activate_rollback_version_callback` — `unzip_file($_POST['tempURL'], WP_PLUGIN_DIR)` then
  `activate_plugin('cozy-addons/cozy-addons.php')`.

Chained, that is a textbook unauthenticated RCE: fetch an attacker zip → learn its temp path → unzip it into the
plugins directory → activate it. **But it is not exploitable below admin**, because both nonces
(`cozy_addons_rollback_version_download` / `_activate`) are minted **only** inside `cozy_addons_rollback_html_schema()`
(`admin/admin-notice.php:308-309`), which is hooked to `admin_post_cozy_addons_rollback` and gated by
`wp_verify_nonce('cozy_addons_rollback_action')` **and** `current_user_can('manage_options')`. An admin who can
roll a plugin back can install plugins anyway, so admin→RCE is not a vulnerability.

This is exactly the check the protocol demands (*where is the nonce printed?*). Here it is admin-only, so it is
an FP — but a **landmine**: the `nopriv` registration means the day the vendor prints those two nonces anywhere
below admin, this becomes unauthenticated RCE. Recorded in the KB with that trigger condition. Same shape as the
`wp-database-backup` (round 21) and `wp-editor` (round 23) notes.

## The real-but-limited finding: cozy-addons wishlist IDOR (code-verified, Pro-gated, LOW)

`cozy_block_wishlist_update_user_wishlist_callback` (`includes/functions.php:1400`, `wp_ajax_nopriv_`) reads
`$_POST['userId']` and does `update_user_meta($user_id, 'cozy_block_wishlist_data', …)` with **no ownership and
no capability check** — a clean unauthenticated cross-user meta write (IDOR): anyone with a valid nonce can
add/remove product IDs on any user's wishlist.

**Why it could not be confirmed in this lab, stated honestly (protocol E-1):** the only gate is
`check_ajax_referer('cozy_block_wishlist_update_user_wishlist','wishlistNonce')`, and that nonce is minted **only**
in the four premium block renders (`blocks/{wishlist,featured-product,featured-product-tabs,product-tab}/render.php`).
`class-blocks.php:66` skips registering premium blocks unless `cozy_addons_premium_access()`. On the **free**
build tested here those blocks never render, the nonce is never printed, and a WP nonce cannot be forged without
`NONCE_SALT` — so an anonymous attacker cannot obtain it. I created a page with `wp:cozy-block/wishlist` and
fetched it anonymously: the block did not render and no `wishlistNonce` appeared, consistent with the premium
gate.

**Net:** exploitable on **Cozy Addons Pro** (the block prints the nonce publicly to anonymous visitors), **not on
free**. Even when reached the impact is low (wishlist product-ID tampering — a low-sensitivity object). Kept as
an open low finding rather than an FP because the missing authorization is unambiguous in source; confirming it
would require a Pro build, which this lab does not have. Not packaged.

## socialsnap (top T1) — by-design public counters

`socialsnap` produced six authz candidates, all the public share/follow engagement counters
(`ss_social_share_clicks`, `ss_sf_counts`, `ss_social_share_api_counts`). These are `nopriv` because a share
button is clicked by anonymous visitors — the intended function, same class as adrotate's click tracker. They
bump vanity-metric post meta / options and validate their data. FP.

## Tiering (all 30 assigned)

- **T1 (full read, 5):** `socialsnap` (surface 23.0), `cozy-addons` (19.5), `cf7-grid-layout` (17.5),
  `wp-booking-system` (10.5), `vod-infomaniak` (9.0)
- **T2 (flow-slice, 6):** `leaflet-maps-marker`, `thrive-automator`, `very-simple-event-list`, `lws-hide-login`,
  `wp-useronline`, `raw-html`
- **T3 (recon + spot-check, 19):** all auto-suppressed.

The new `unauth=` triage bonus surfaced socialsnap / cozy-addons / wp-booking-system into T1 by their nopriv
entry points — which is what put the cozy rollback landmine and the wishlist IDOR in front of the manual read.
It did its job (pull unauth surface up) even though nothing confirmed this round.

## Why the 54 were FP (representative classes)

- **By-design public endpoints (socialsnap share/follow counters ×6, wp-booking-system form submission,
  very-simple-event-list feed, wp-useronline, leaflet public map output ×6):** the anonymous caller is the
  intended user.
- **Admin-gated (cozy rollback chain, wp-booking-system upgrader ×2 + backup, socialsnap settings import,
  vod-infomaniak, leaflet tools, raw-html screen options, cf7 metabox):** nonce minted only on capability-gated
  admin screens.
- **Vendored libraries (cf7-grid-layout: voku/portable-utf8, portable-ascii, symfony polyfills ×3):** recurring
  FP class, not plugin-authored.
- **Internal log / not-a-sink (thrive-automator error handler + utils, cf7 debug api, lws-hide-login):** the
  flagged flow does not reach an HTTP sink with attacker-controlled markup.

## Lab hygiene

`cozy-addons` deactivated and its directory deleted; test page "RT Wishlist Page" (id 83) and user `rtvictim24`
deleted; no orphaned posts remain. `active_plugins` matches the baseline; front-end HTTP 200. **Left in place
deliberately:** `rt_solace_authz_verify_helper.php` (the round-21 solace PoC helper).

## Cumulative

KB after round 24: **5,697 findings · 339 confirmed · 4,652 false positives.** ~570 plugins across rounds 6–24.
Confirmed-finding rate is lumpy: rounds 21–23 each produced one (some strong), round 24 produced none. The
constant across all of them is that the manual "where is the nonce minted / is this reachable in the supported
config" check is what separates the real bug from the 50 that look identical to automation.

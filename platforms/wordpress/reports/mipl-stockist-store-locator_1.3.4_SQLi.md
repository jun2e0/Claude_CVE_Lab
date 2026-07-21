# MIPL Stockist Store Locator — Unauthenticated SQL Injection

- **Plugin:** MIPL Stockist/Store Locator (`mipl-stockist-store-locator`)
- **Version tested:** 1.3.4 (latest at time of test)
- **Environment:** local Docker — WordPress 6.x / PHP 8.3 / MySQL 8, `http://localhost:8080` only
- **Class:** SQL Injection (CWE-89), unauthenticated, blind (time-based confirmed)
- **Status:** **CONFIRMED** dynamically (engine 3) — `SLEEP(3)` → 3.08s vs 0.11s benign
- **Severity:** High (blind DB read; CVSS ~7.5 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`)
- **Date:** 2026-07-18

> Internal research record. Handle per the project's Responsible Disclosure policy — no external
> publication before author notification + patch / 90-day grace.

## Summary

The store-search handler `mipl_get_stores_html()` reads the user-supplied search distance and coordinates
with `sanitize_text_field(wp_unslash($_POST[...]))` and concatenates them **unescaped** into a raw
`$wpdb->get_col()` distance query. `wp_unslash()` removes WordPress's magic-quotes slashes and
`sanitize_text_field()` does **not** escape SQL metacharacters, so a single quote reaches the quoted SQL
string and breaks out. The handler is reachable **unauthenticated** — its only guard is a WordPress nonce,
which for logged-out visitors is a public CSRF token rendered on the store-locator page and identical for
all anonymous users.

## Root cause

`include/class-mipl-stockist-stores.php`:

```php
// mipl_get_stores_html()  (registered on 'init' when POST mipl_action == 'miplsl_load_store')
if (empty($_POST['mipl_sl_filter_nonce']) ||
    !wp_verify_nonce(sanitize_text_field(wp_unslash($_POST['mipl_sl_filter_nonce'])), 'mipl_sl_filter_action')) {
    return false;                                   // :310  — nonce only, NO capability check
}
...
$distance  = sanitize_text_field(wp_unslash($_POST['mipl_sl_distance']));                    // :318
$latitude  = sanitize_text_field(wp_unslash($_POST['mipl_sl_current_location_latitude']));   // :319
$longitude = sanitize_text_field(wp_unslash($_POST['mipl_sl_current_location_longitude']));  // :320
...
$query = "SELECT post_id, ( $unit * acos ( cos ( radians('$latitude') ) * cos( radians(`latitude`) )
        * cos( radians(`longitude`) - radians('$longitude') ) + sin ( radians('$latitude') )
        * sin( radians(`latitude`) ) ) ) AS `distance`
        FROM `$sl_table_name` HAVING distance < '$distance' ORDER BY `distance`";              // :352
$nearest_store_ids = $wpdb->get_col($query);                                                  // :355
```

`$unit` is a fixed float (from the km/mile option), but `$distance`, `$latitude`, and `$longitude` are
attacker-controlled and interpolated inside single quotes with no escaping/prepare.

**Why `sanitize_text_field(wp_unslash())` does not protect:** WP `wp_magic_quotes()` addslashes `$_POST`
(`'` → `\'`). `wp_unslash()` removes that (`\'` → `'`). `sanitize_text_field()` only strips tags/collapses
whitespace — it keeps `'`, parentheses, and SQL keywords. So the raw `'` reaches `... < '$distance'` and
breaks out. (Contrast: the same concat *without* `wp_unslash` would be magic-quotes-protected.)

## Reachability (unauthenticated)

- Registration: `mipl-stockist-store-locator.php:160` adds the `init` action only when
  `$mipl_action = filter_input(INPUT_POST,'mipl_action',...) === 'miplsl_load_store'`.
- Guard: only the `mipl_sl_filter_nonce` nonce (line 310). No `current_user_can`. For logged-out users the
  `mipl_sl_filter_action` nonce is identical for everyone and is rendered in the
  `[mipl_stockist_store_locator]` search form on the public page, so an attacker harvests it with a simple
  GET, then replays it. It is a CSRF token, not an authorization control.

## Reproduction (local lab)

1. Activate the plugin; place `[mipl_stockist_store_locator]` on a public page; add ≥1 store (so
   `wp_mipl_store_locator` has a row — the `HAVING`/`SELECT` expression is evaluated per row).
2. Unauthenticated, GET the page and extract `mipl_sl_filter_nonce`.
3. Unauthenticated POST (to any front-end URL):
   ```
   mipl_action=miplsl_load_store
   mipl_sl_filter_nonce=<harvested nonce>
   mipl_sl_current_location_latitude=40.0
   mipl_sl_current_location_longitude=10.0
   mipl_sl_distance=999999' AND SLEEP(3)-- -
   ```
4. Observed: response takes **3.08s** (vs **0.11s** with a benign `mipl_sl_distance=50`) — `SLEEP(3)`
   executed inside the `HAVING` clause. Confirmed at the SQL layer too (identical query via `$wpdb->get_col`
   returned in 3.0s with no error).

Injectable parameters: `mipl_sl_distance` (clean `HAVING '...'` breakout), and
`mipl_sl_current_location_latitude` / `mipl_sl_current_location_longitude` (same tainted source; nested
`radians('...')` context). Being blind, it is escalatable to full read of `wp_users` (password hashes) and
secrets via boolean/time-based extraction.

## Patch

Use prepared statements / numeric casts — these values are numeric:

```php
$latitude  = (float) $_POST['mipl_sl_current_location_latitude'];
$longitude = (float) $_POST['mipl_sl_current_location_longitude'];
$distance  = (float) $_POST['mipl_sl_distance'];
$query = $wpdb->prepare(
    "SELECT post_id, ( %f * acos( cos( radians(%f) ) * cos( radians(`latitude`) )
       * cos( radians(`longitude`) - radians(%f) ) + sin( radians(%f) ) * sin( radians(`latitude`) ) ) )
       AS distance FROM `{$sl_table_name}` HAVING distance < %f ORDER BY distance",
    $unit, $latitude, $longitude, $latitude, $distance
);
$nearest_store_ids = $wpdb->get_col($query);
```

Do not rely on `sanitize_text_field` for SQL context. Consider adding a capability/context check if the
endpoint is not intended for anonymous use.

## References

- CWE-89. WordPress: always use `$wpdb->prepare()` for interpolated values; `sanitize_text_field` is not an
  SQL sanitizer; `wp_unslash` removes the magic-quotes layer.

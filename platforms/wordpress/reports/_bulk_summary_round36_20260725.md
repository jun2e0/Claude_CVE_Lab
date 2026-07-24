# Round 36 — 10k–200k sample diagnosis (gated protocol)

- **Date:** 2026-07-25
- **Pool:** `pick_targets.py` high-risk categories, 10,000 ≤ installs ≤ 200,000, unscanned → **18 slugs**
  (only 18 unscanned remained in this band — it is nearly exhausted): ultimate-member, custom-facebook-feed,
  pretty-link, wpcf7-redirect, filebird, loginpress, adminimize, optimole-wp, aryo-activity-log, burst-statistics,
  user-switching, post-views-counter, 3d-flipbook-dflip-lite, imsanity, post-duplicator, custom-post-type-permalinks,
  skyboot-custom-icons-for-elementor, admin-site-enhancements
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep` — 37 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**; 36 manual FP + 1 retained real finding

## Outcome (first)

- **1 genuine (low-severity) finding — first non-FP in 9 rounds:**
  **`optimole-wp` ≤ 4.2.10 — broken access control / missing authorization on `optml_fetch_logs`.**
  A **Subscriber**-level authenticated user can read the plugin's image-offload debug logs. **Low severity**
  (log content = attachment IDs + offload/rollback status/error strings; **no secrets, no other-user PII**;
  output is `esc_textarea`'d so not XSS). **Not yet dynamically confirmed.**
- The other 36 candidates resolved to false-positive / nil-impact on manual review, each with a written KB reason.

## The one real finding (honest severity)

**`optimole-wp` 4.2.10 — `wp_ajax_optml_fetch_logs` missing capability check** (`inc/logger.php:216`)

- **Registration is unconditional:** `optimole-wp.php:112` `optml()` → `Optml_Main::instance()` →
  `Optml_Media_Offload::instance()` (`media_offload.php:147`, *before* the `is_connected()` check) →
  `Optml_Logger::instance()` constructor (`logger.php:66`) `add_action('wp_ajax_optml_fetch_logs', …)`. So the
  handler exists for **any** authenticated request, including a Subscriber's `admin-ajax.php` call.
- **Gate is only a CSRF nonce, not authorization:** the handler does `wp_verify_nonce($_REQUEST['nonce'], 'wp_rest')`
  and **no `current_user_can`**. The `wp_rest` nonce is the general REST CSRF token that every logged-in user
  (incl. Subscriber) possesses. `nonce ≠ authorization`.
- **What is exposed:** `type` is allowlisted to `offload`/`rollback` (no arbitrary file read); it returns
  `nl2br(esc_textarea(tailCustom(uploads/optimole-logs/{offload,rollback}.log)))` — image-offload operational logs:
  `Image ID: N has been offloaded/rolled back/…`, retry counts, error and exception messages (possibly server file
  paths). **No API keys / credentials / other users' PII.**
- **Severity:** **Low.** Textbook missing-authz on a read endpoint, but low-sensitivity data; only meaningful on
  sites with offload enabled (logs populated). Rough CVSS ~4.3 `AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N`.
- **Status:** retained as an annotated **Candidate** (`kb: 8ed2fe64862652e2`, `manual_verdict=likely_true_positive_bac`).
  Dynamic confirmation (Subscriber + `wp_rest` nonce + seeded log on the local target) and submit-file packaging are
  the optional next step — pending the researcher's decision, given the modest severity.

## The strong leads that were clean (why)

- **`ultimate-member`** — the `call_user_func` in `ajax_select_options` is the **patched** form of UM's historical
  arbitrary-callback RCE: `check_ajax_nonce` + an admin-configured `allowed_choice_callbacks` allowlist
  (`in_array` strict) + `is_source_blacklisted`. `um_request_user_data` acts only on `get_current_user_id()`'s own
  email via WP's `wp_create_user_request` + `wp_send_user_request` **double-opt-in email** (no IDOR). Redirect
  helpers take their URL from a filter/`home_url()`/param and `esc_js` the JS path.
- **`pretty-link`** — the REST `/links` index is gated by `current_user_can(Page::capability())` and builds SQL with
  a `safeOrderBy()` **allowlist**, `order` forced to `ASC`/`DESC`, `include` cast to `intval`, prepared `WHERE`
  params. The `Engine` redirect is the by-design shortener redirect (CRLF-stripped).
- **`wpcf7-redirect`** — the `download-file` REST route is `permission_callback current_user_can('manage_options')`
  (admin) **and** `readfile()` is guarded by a `wp_normalize_path` uploads-dir prefix check.
- **`custom-facebook-feed` / `loginpress` / `adminimize`** — all three settings-import handlers gate on their nonce
  + `manage_options` (or Smash Balloon's `manage_custom_facebook_feed_options`) and use `json_decode` (**not**
  `unserialize` → no object injection).
- **`filebird`** — `Tree.php` `get_results`/`get_var` run a `$wpdb->prepare()`'d or fully-literal query, no request
  input. **`aryo-activity-log`** — `selected($_REQUEST['…show'], $key, false)` never echoes the request value.

## Note (patterns)

Reinforces memory's **`nonce ≠ authorization`** class — but this time as a **true positive**: the distinguishing
factors are (1) the nonce is the *global* `wp_rest` token (held by every logged-in user, so it gates CSRF not
privilege), (2) there is genuinely **no** `current_user_can`, and (3) the sink discloses file content. The recurring
*FP* shape (admin-minted plugin-specific nonce that is only obtainable by the capable user) does **not** apply here.
Also reinforced: UM's allowlisted `call_user_func` (patched RCE), `json_decode`≠`unserialize` for settings import,
`selected()` not echoing its first arg, and vendored/prepared-SQL FPs.

## Lab hygiene

No plugin installed to the live target this round (static review only). Baseline unchanged.

## Cumulative

KB after round 36: **5,700 findings · 341 confirmed · 7,182 false positives.** The 10k–200k band is now nearly
exhausted (only 18 unscanned remained). After 8 fully-quiet popular-tier rounds, this round surfaced one **genuine
but low-severity** missing-authz finding (optimole-wp) — recorded honestly, not inflated. The higher-yield move
remains dropping to the less-audited 1k–5k band.

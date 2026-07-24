# Round 28 — 5k–50k sample diagnosis (gated protocol)

- **Date:** 2026-07-24
- **Pool:** `pick_targets.py` high-risk categories, 5,000 ≤ installs ≤ 50,000, unscanned → 30 slugs
  (frontend/webhook/auth/payment-heavy set: wp-user-frontend, directorist, wc-frontend-manager, woo-wallet,
  two-factor-authentication, wp-webhooks, back-in-stock, poptin, bit-integrations, fluent-booking, …)
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep` — 235 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**; 1 Confirmed + 234 manual FP

## Outcome (first)

- **1 CONFIRMED finding — `directorist` 8.8.7 path traversal / arbitrary file move** (dynamically confirmed).
  **Recorded, not packaged** (per user decision) because it is an **incomplete-fix variant of CVE-2025-10488**,
  reachable at **Subscriber** level via REST (not a fresh 0-day, not unauthenticated).
- **234 candidates → manual false positive**, each with a written per-plugin reason in the KB.

## The confirmed finding — directorist 8.8.7 (incomplete fix of CVE-2025-10488)

`SubmissionController::get_file_value()` (`includes/classes/class-submission-controller.php:200`) does
`rename( $temp_dir . $value, $target_dir . $value )` where `$value = File_Field::get_value( $posted_data )` is the
**raw, unsanitized** file-field filename (`directorist_get_var` returns the value verbatim; `File_Field` does not
override `get_value`; file fields skip `$field->sanitize()`). A `../` in `$value` escapes the intended
`uploads/atbdp_temp/` directory.

**Dynamically confirmed** by exercising the real method via reflection: a file-field value `../../rt_poc_escaped.txt`
moved a file **out of `wp-content/uploads/` into `wp-content/`** (the control value stayed inside `atbdp_temp/`).

**Reachability (traced through code):**
- `POST /wp-json/directorist/v2/listings` → `Version2\Listings_Controller::create_item` (routes registered
  unconditionally on `rest_api_init`, `rest-api/init.php:138-142`) → `SubmissionController::submit( $_POST, 'api' )`.
- `create_item_permissions_check` → `check_post_permissions('create')` → `current_user_can('publish_at_biz_dirs')`,
  a capability `class-roles.php:104-142` grants to **subscriber** (and author/contributor/customer/vendor) by default.
- No sanitization between the request and the sink (the `'api'` `validate_file_field` checks existence/mime, not
  traversal).

**Why it's an incomplete fix:** CVE-2025-10488 (unauthenticated arbitrary file move via `add_listing_action`) was
patched by adding `sanitize_file_name()` in `class-add-listing.php:596` (the AJAX image path). The AJAX path does
**not** reach this sink (file fields fall into the `default` switch case = stored as meta; images use the patched
path). The refactored **REST/SubmissionController** path never received the same sanitization → the traversal
persists in 8.8.7, now reachable by an authenticated Subscriber.

**Honest scope:** ① requires the target directory's submission form to contain a **file-type** custom field;
② source & target share `$value`, so placement is offset-constrained — an arbitrary file **move/rename**
(integrity/DoS; source can be any existing file via `file_exists` gate), **not** clean arbitrary-read/RCE (the temp
upload handler blocks `.php` via `wp_handle_upload` mimes). Severity: Subscriber-level path traversal.

## The other 29 — clean (representative)

- **`pexlechris-adminer`** (128 candidates): all inside the **vendored Adminer** single-file DB tool; access gated
  by `have_current_user_access_to_pexlechris_adminer()` = `current_user_can(manage_options/manage_wp_adminer)`, and
  Adminer is only `include`d for admins — an admin XSS-ing their own DB tool is meaningless.
- **`wp-marketing-automations`**: `call_user_func` "RCE" is `check_nonce` (nonce + `manage_options`) **and** an
  allowlisted callback (`get_callable_object` → `BWFAN_Common::get_<type>`); `print_r` writes to a log file;
  redirects are admin-configured email-tracking links; the flagged SQLi is `$wpdb->prepare`'d one line up.
- **`portfolio-filter-gallery`** (authz=15): every handler starts with `PFG_Security::verify_ajax_nonce` +
  `can_manage_galleries()` (`edit_posts`) — engine4 missed the helper wrappers (recurring class-8 FP).
- **`advanced-gutenberg`**: LFI:640 is a `$approach === 'include'` display-condition **string** (not PHP
  `include()`); contact/newsletter save is a nonce + captcha + rate-limited public form.
- **`checkout-field-editor`** / **`hide-admin-bar`** / **`social-media-feather`**: unauth but nil-impact rating/
  banner dismiss (hardcoded option writes, never reflected).
- **`userswp`** (fixed-table SQL, hardcoded-message JSON echoes), **`wc-frontend-manager`** (SQLi in a `/* */`
  comment), **`back-in-stock`** (int-cast reflection), **`fluentforms-pdf`** (vendored mPDF), **`google-authenticator`**
  (admin self-XSS on 2FA profile), **`addfunc-head-footer-code`** (admin-set code by design).

## New lessons learned (added to memory)

- **CVE-variant / incomplete-fix in a refactored path**: a confirmed sink may be a **known CVE re-introduced in a
  parallel code path** the vendor's fix didn't cover. Always (a) web-search the plugin+class for an existing CVE
  before packaging, and (b) trace which entry point actually reaches the sink — it may differ from the CVE's vector
  (here: CVE fixed the AJAX image path; the sink lives in the REST/SubmissionController path).
- **Reflection confirms the SINK, not the reachability.** Calling a protected method directly proves the bug but
  says nothing about entry point / capability. Trace the real caller chain, route registration, and
  `current_user_can` before assigning severity. (Initial guess "Contributor/guest AJAX" was wrong; correct answer
  "Subscriber via REST V2".)
- **Directory/vendor CPTs grant listing caps to Subscriber.** Directorist grants `publish_at_biz_dirs` (and
  edit/delete) to subscriber/customer/vendor roles by default — a REST/AJAX handler gated on the CPT's
  `publish_*`/`edit_*` cap is Subscriber-reachable, not Author+.

## Lab hygiene

`directorist` was installed to the local Docker target for the dynamic confirmation; PoC artifacts (seeded files,
temp `rt_dir_poc.php`) were removed by the PoC script / cleanup. `directorist` deactivated and removed after
verification. `quick-adsense-reloaded` (R26 hands-on) and `rt_solace_authz_verify_helper.php` (R21) left as the user
had them.

## Cumulative

KB after round 28: **5,699 findings · 341 confirmed · 5,565 false positives.** ~30 new plugins scanned. The one
confirmed finding is a Subscriber-level incomplete-fix variant of CVE-2025-10488 — surfaced because the unauth/
high-impact recon bias pulled directorist's frontend-submission file handling into T1.

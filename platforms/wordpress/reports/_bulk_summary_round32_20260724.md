# Round 32 — 10k–200k sample diagnosis (gated protocol)

- **Date:** 2026-07-24
- **Band change:** the requested **10k–50k** band returned **0 unscanned** (it is a subset of the 5k–50k range
  fully covered in rounds 27–31). Widened the ceiling to **10k–200k** to reach the unscanned 50k–200k popular tier.
- **Pool:** `pick_targets.py` high-risk categories, 10,000 ≤ installs ≤ 200,000, unscanned → 30 slugs
  (events-manager, bookly, simply-schedule-appointments, import-users-from-csv, insert-php, site-reviews,
  wordfence-login-security, wp-google-map-plugin, wp-retina-2x, …)
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep` — 185 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**; 185 manual FP

## Outcome (first)

- **0 new packageable findings.** Every candidate resolved to false-positive or nil-impact on manual review.
- This popular tier (10k–200k installs) is well-hardened; the unauth/high-impact bias surfaced the right sinks
  (unauth REST unlink/copy, a code-execution plugin's `call_user_func`, a user-import upload) — each was
  mis-attributed or properly gated.
- **185 candidates → manual false positive**, each with a written per-plugin reason in the KB.

## The strong leads, and why they're clean

- **`events-manager`** (surface 99.5, 73 candidates, unauth=6) — the `copy()` at `em-wpfc.php:200` is
  `EM_DateTime->copy()` (an object-method datetime clone, **not** PHP `copy()`); the LFI "include/require" hits are
  the option **key names** `categories_include`/`tags_include` (not PHP `include()`); `handle_revert`'s `unlink` is
  nonce-bound to the specific `file_id` and temp-dir-scoped; `em-actions.php:915` echoes **filtered
  `ob_get_clean()`** template output (`$_REQUEST['action']` only builds the filter hook name). A mature,
  traversal-aware plugin (`handle_load` has explicit `../` guards).
- **`wp-retina-2x`** — every REST route has `permission_callback => can_access_settings/can_access_features`
  (engine's "rest-open" mis-resolved); the `unlink` targets are image-size variant files derived from WP attachment
  metadata (`$meta['sizes'][name]['file']`) with `file_exists`+`is_file` checks — not attacker paths.
- **`wp-google-map-plugin`** — importer `fopen`/`file_get_contents` read the admin-uploaded CSV/KML; the
  `maybe_unserialize` sources are `get_option('wpgmp_settings')` (admin map settings, not attacker-writable).
- **`import-users-from-csv-with-meta`** — the upload/`fopen`/`unlink` are the admin CSV user-import flow
  (capability+nonce); user creation requires the import capability (admin) → no low-priv privilege escalation.
- **`insert-php`** — the `call_user_func($sanitize_function_name, $value)` is a `get_param` helper whose callback is
  a **plugin-code-supplied sanitizer name** (not request-derived); the plugin's PHP-snippet execution is admin-only
  by design (like Code Snippets).

## Note (patterns reinforced, already in memory)

Two dataflow over-reports recurred: an **object method named like a dangerous function** (`$obj->copy()` flagged as
file `copy()`) and an **option/array key whose name contains `include`** (`categories_include`) flagged as PHP
`include()`. Both join the existing "verify the sink is the real language construct, not a same-named method/key"
note. Also reinforced: `call_user_func` where the callback is a **config/sanitizer name chosen by plugin code** is
not RCE; REST `permission_callback` presence (any callable other than `__return_true`) means the engine's
"rest-open" tag needs verifying.

## Lab hygiene

No plugin was installed to the live target this round (static review only). Baseline unchanged.

## Cumulative

KB after round 32: **5,699 findings · 341 confirmed · 6,410 false positives.** ~30 new plugins scanned in the
raised 10k–200k band. Another quiet round in the popular tier — every real unauth/upload/deserialize surface the
bias prioritized was hardened (nonce-bound file ops, permission-gated REST, admin-only import/exec) or mis-flagged
(object methods, `_include` key names) — no inflation.

# Round 37 — 5k–500k sample diagnosis (gated protocol)

- **Date:** 2026-07-25
- **Pool:** `pick_targets.py` high-risk categories, 5,000 ≤ installs ≤ 500,000, unscanned → **14 slugs**
  (only 14 unscanned remained — the high-risk category pools are heavily exhausted; all 14 are ~300k-install
  mega-plugins): formidable, wp-security-audit-log, wp-seopress, wp-google-maps, eps-301-redirects, ad-inserter,
  add-to-any, stops-core-theme-and-plugin-updates (Easy Updates Manager), members, simple-history, otter-blocks,
  shortpixel-image-optimiser, broken-link-checker-seo, simple-custom-post-order
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep` — 65 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**; 65 manual FP

## Outcome (first)

- **0 new findings.** Every candidate resolved to false-positive / nil-impact on manual review, each with a written
  KB reason. This was a batch of very mature, heavily-audited 300k-install plugins — the expected FP-heavy result.
- The unauth/high-impact bias surfaced two genuinely dangerous-looking shapes — a `call_user_func([$this,$subaction])`
  **arbitrary method dispatch** (Easy Updates Manager) and a `readfile($path)` **dynamic-content server**
  (otter-blocks) — both of which turned out to be correctly gated.

## The strong leads, and why they're clean

- **`stops-core…` (Easy Updates Manager)** — `axios_ajax_handler`/`ajax_handler` do
  `call_user_func([$this, $subaction], $data)` with `$subaction` request-controlled, but both are gated **first** by
  `current_user_can('manage_options')` / `capability_required()` **then** `wp_verify_nonce('eum_nonce')` +
  `method_exists`. Admin-only dynamic dispatch → not low-priv.
- **`otter-blocks`** — the `/dynamic` media `readfile($path)` is hardened: `type` allowlisted; `fallback` forced
  through `get_safe_fallback_path` (`realpath` + `strpos(uploads_basedir)` + `getimagesize` → uploads-dir images
  only); other paths are post-thumbnail / avatar / theme-logo; `permission_callback` = published-post **or**
  `current_user_can('edit_post')`. The hardened form of the earlier dynamic-content LFI.
- **`formidable`** — `FrmEntry::getOne` builds `it.id=%d`/`it.item_key=%s` then `$wpdb->prepare()` at the call site;
  the flagged `get_row`/`get_results` receive the already-prepared string (`check_cache` wrapper). `call_user_func`
  are config field-sanitizer callbacks; `kses` is escaping.
- **`members`** — role import is `check_admin_referer` + `current_user_can('edit_roles')` (admin-level cap) +
  `json_decode`. **`wp-seopress`** — settings import is nonce + `seopress_capability('manage_options')` + `json_decode`.
- **`wp-google-maps`** — the `nopriv` `onReportRestAPIBlocked` only writes the **current timestamp** to an option
  (no reflected/stored request value → nil impact).
- **`shortpixel`** (checked against the R36 optimole pattern) — AJAX handlers use **action-specific** nonces
  (`processing`/`ajax_request`) localized to `shortpixel-processor`, which is enqueued **only** on shortpixel
  settings/bulk/media/editor screens (all `manage_options` / `upload_files`+`edit_posts`). A Subscriber can't load
  those screens to mint the nonce → **not** the optimole `wp_rest` inversion. FP.
- **`simple-history`** — `handle_auto_update_change` only registers an `update_option` **observer that logs** the
  toggle (it's an audit logger; it does not perform the change); `maybe_unserialize` source is the Redirection
  plugin's admin-configured `action_data` (2nd-order from admin config).
- **`ad-inserter`** — an admin-only ad-**code**-insertion tool: `call_user_func` runs the admin's own ad PHP by
  design; the `echo $_SERVER['HTTP_*']` are the `manage_options` ai-debug dump reflecting the requester's **own**
  headers (self-XSS at most).

## Note (patterns — all already in memory)

Reinforces: admin-gated dynamic `call_user_func([$this,$method])` dispatch (cap check *before* the dispatch =
class-8), `realpath`+uploads-confinement hardened `readfile`, `$wpdb->prepare` at the call site (linter can't see
it), `nopriv` handler that writes only a server-side timestamp (nil impact), `json_decode`≠`unserialize` for
settings import, audit-logger `maybe_unserialize` from admin-config source, and — as a **negative** check of the R36
finding — the optimole `wp_rest` inversion does **not** recur in shortpixel (action-specific nonce minted only on
cap-gated screens = the FP shape). No new pattern.

## Lab hygiene

No plugin installed to the live target this round (static review only). Baseline unchanged.

## Cumulative

KB after round 37: **5,700 findings · 341 confirmed · 7,286 false positives.** The 5k–500k high-risk category pool
is now nearly exhausted (only 14 unscanned remained, all 300k-install mega-plugins). As expected for that tier,
0 findings — every real dispatch/read/SQL/nopriv surface was admin-gated, hardened, prepared, or nil-impact. The one
genuine (low-severity) finding of these last two rounds remains **optimole-wp** (R36). The higher-yield move is still
the less-audited 1k–5k band.

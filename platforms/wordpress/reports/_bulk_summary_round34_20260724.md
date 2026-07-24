# Round 34 — 10k–200k sample diagnosis (gated protocol)

- **Date:** 2026-07-24
- **Pool:** `pick_targets.py` high-risk categories, 10,000 ≤ installs ≤ 200,000, unscanned → 30 slugs
  (download-manager, folders, feeds-for-youtube, ninjafirewall, matomo, wp-all-import/export, advanced-ads,
  advanced-access-manager, capability-manager-enhanced, shopengine, …)
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep` — 120 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**; 120 manual FP

## Outcome (first)

- **0 new packageable findings.** Every candidate resolved to false-positive or nil-impact on manual review.
- **120 candidates → manual false positive**, each with a written per-plugin reason in the KB.

## The strong leads, and why they're clean

- **`download-manager`** (WPDM, unauth=2) — the two unauth `die/exit` "XSS" (`User/Login.php:237`,
  `__/Apply.php:495`) output **hardcoded strings** (`'error'`, `'toosoon'`, `'ID Missing!'`) or an int-cast
  `downloadLink(id)` inside a hardcoded HTML template — no reflection. The `fopen`/`unlink` are admin package-file
  management; the Settings `die/exit` and AssetManager `file_put_contents` are capability+nonce.
- **`folders`** — the 10 single-engine SQLI are `$wpdb->prepare()`'d (the prepare is on the line above the
  `get_results`, which the regex missed); the folder AJAX handlers are nonce + `current_user_can` gated.
- **`feeds-for-youtube`** — the authz handlers use Smash Balloon's custom cap
  `sby_current_user_can('manage_youtube_feed_options')` + `check_ajax_referer('sby-admin')` (class-8, unrecognized
  by engine4); the `sby_dismiss_*` handlers are nil-impact notice dismissals.
- **`ninjafirewall`** / **`matomo`** — WAF-engine internals and the vendored Matomo analytics app, admin-context by
  design.

## Note (patterns reinforced — all already in memory)

`die/exit`/`echo` flagged as XSS in a request-handling flow but emitting **hardcoded strings** (WPDM login errors);
single-engine SQLI where `$wpdb->prepare()` sits on the **line above** the query call (folders); vendor **custom
capability** functions (`sby_current_user_can`) reading as `guards=none` (Smash Balloon). No new pattern.

## Lab hygiene

No plugin was installed to the live target this round (static review only). Baseline unchanged.

## Cumulative

KB after round 34: **5,699 findings · 341 confirmed · 6,793 false positives.** ~30 new plugins in the 10k–200k
tier. Another quiet popular-tier round — every real unauth/file/authz surface was hardcoded output, prepared SQL,
custom-cap-gated, or vendored — no inflation.

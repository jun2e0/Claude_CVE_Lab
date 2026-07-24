# Round 35 — 10k–200k sample diagnosis (gated protocol)

- **Date:** 2026-07-24
- **Pool:** `pick_targets.py` high-risk categories, 10,000 ≤ installs ≤ 200,000, unscanned → 30 slugs
  (filester, give, two-factor, login-lockdown, add-search-to-menu, wp-live-chat-support, modula-best-grid-gallery,
  envira-gallery-lite, bdthemes-element-pack-lite, bdthemes-prime-slider-lite, omnisend, embedpress, acf-extended,
  pods, cleantalk-spam-protect, leadin, wp-migrate-db, …)
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep` — 221 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**; 221 manual FP

## Outcome (first)

- **0 new packageable findings.** Every candidate resolved to false-positive or nil-impact on manual review.
- The unauth/high-impact bias surfaced a vendored elFinder file-manager, nopriv AJAX search, and a large
  cluster of admin AJAX — each was role-gated at registration, a by-design public read, or a custom-cap wrapper.
- **221 candidates → manual false positive**, each with a written per-plugin reason in the KB.

## The strong leads, and why they're clean

- **`filester`** (11 candidates — File Manager, embeds elFinder) — the RCE/LFI candidates are all inside the
  **vendored elFinder** library (`elFinder.class.php` `call_user_func` command-dispatch, `elFinderConnector` `exec`,
  volume `include`s). filester's own AJAX connector `wp_ajax_fs_connector` **and** the file-manager admin page are
  registered **only inside `if ($this->isAlowUserAccess())`** (`FileManager.php:63-78`), which returns true solely
  for `administrator`/`super_admin` or a role the admin **explicitly** added to the `list_user_alow_access` option.
  A Subscriber not on that list → `isAlowUserAccess()` false → `fs_connector` is **never registered** → the elFinder
  connector is unreachable. The `$this->fmCapability='read'` side-effect assignment registers nothing on its own.
  Admin file-manager = inherent admin RCE by design (theme-editor class); historical unauth CVEs were fixed via
  exactly this gate.
- **`give`** (89 candidates — GiveWP donations) — `give_ajax_form_search` (`wp_ajax_nopriv`) is the **by-design
  public donation-FORM search** (reads only published forms). Immediately below it, `give_ajax_donor_search`
  **is** gated by `current_user_can('view_give_reports')` + `esc_sql` — a deliberately asymmetric, well-designed
  access model. Add-on file upload/unlink = capability + nonce admin add-on install; the "LFI" hits are
  config-driven payment-gateway router/webhook class loading.
- **`cleantalk-spam-protect`** (38 authz) — every handler routes through `Cleantalk\ApbctWP\AJAXService`
  (`AJAXService.php:81-83`) which does `check_ajax_referer(admin_nonce_id)` + `if (!current_user_can('manage_options'))`
  (class-8 custom wrapper, unrecognized by engine4); the `nopriv` paths are by-design public spam validation.
- **`pods`** (7 unauth) — Pods framework frontend form/view AJAX handlers (by-design public Pods forms) carrying the
  Pods nonce; field rendering is the admin field-group editor; SQL uses Pods' prepared query builder.
- **`bdthemes-*` / `acf-extended` / `embedpress` / `modula` / `envira`** — Elementor/ACF/gallery **admin builder**
  AJAX (edit context, nonce) and widget templates loaded from each plugin's own template dir — no low-priv reach.

## Note (patterns — all already in memory)

Reinforced, no new class: **registration-gated AJAX** (handler `add_action('wp_ajax_…')` placed *inside* a
role/capability `if`-block, so the endpoint simply doesn't exist for low-priv users — engine4 sees the handler but
not the enclosing guard); **by-design public `nopriv` read** sitting right beside a cap-gated sibling (GiveWP form vs
donor search); **class-8 custom-cap AJAX base service** (`AJAXService` nonce+`manage_options`); **vendored
third-party library** internals (elFinder) reached only through the host plugin's own gated connector.

## Lab hygiene

No plugin was installed to the live target this round (static review only). Baseline unchanged.

## Cumulative

KB after round 35: **5,699 findings · 341 confirmed · 7,124 false positives.** ~30 new plugins in the 10k–200k
tier. Eighth consecutive quiet popular-tier round — every real elFinder/upload/`nopriv`/authz surface the bias
prioritized was registration-gated, by-design public, custom-cap-gated, or vendored — no inflation. (The single
confirmed finding of this multi-round sweep remains directorist 8.8.7 path traversal, an incomplete-fix variant of
CVE-2025-10488, found earlier in the 5k–50k band — reinforcing that the less-audited 1k–5k tier historically yields
more than this well-hardened popular tier.)

# mVDP Round Summary (continued) — 20260902_191247

- **Mode:** mVDP continuation — a prior session scanned the 10 targets
  (`_bulk_summary_20260902_130741.md`) and its manual engine-1 read flagged two findings,
  then closed **before building PoCs**. This session re-derived both from source, dynamically
  confirmed them (engine 3), ran the chaining gate + CVE due-diligence, and packaged the new one.
- **Carried-in findings (from the closed session's manual read):**
  - `yith-woocommerce-tab-manager` 2.15.0 — Stored XSS (Author+)
  - `mapsvg-lite-interactive-vector-maps` 8.15.0 — SSRF (Contributor+)
- Both were **missed by the automated pipeline** (yith auto-report = candidates only, no Author+
  content XSS; mapsvg auto-report = "clean") → both are **manual engine-1 findings**, re-confirmed here.

## Finding 1 — yith-woocommerce-tab-manager 2.15.0 — Author+ Stored XSS · **CONFIRMED · PROBABLY NEW**

### Root cause
- Tab content field `ywtm_text_tab` (`includes/admin/meta-boxes/tab-metabox.php:49-52`,
  `type => 'ywtm-modal-editor'`) defines **no `yith-sanitize-callback`**.
- The YIT metabox save routine `sanitize_and_save_field()`
  (`plugin-fw/includes/class-yit-metabox.php:459-462`) only sanitizes when a field has that
  callback → the `else` branch stores the value **raw** via `update_post_meta('_ywtm_text_tab', $value)`.
- Rendered unescaped: `includes/class-yith-tab-manager-frontend.php:99` `echo $tab->show_tab_content()`
  → `templates/woocommerce/single-product/tabs/default.php:12` `echo do_shortcode( $default )`.
- CPT `ywtm_tab` uses `capability_type => 'post'` with **no `map_meta_cap`** → publishing needs
  `publish_posts` = **Author**. Authors do **not** have `unfiltered_html` (single-site or multisite),
  so storing `<script>`/`<img onerror>` is a genuine privilege violation. Tab default type is `global`
  → renders on **every product page** (site-wide).

### Dynamic verification (engine 3)
- Created Author `ywtm_xss_author` (`publish_posts=true`, **`unfiltered_html=false`**).
- Real metabox HTTP save (valid `_wpnonce` + `yit_metaboxes_nonce`) stored
  `_ywtm_text_tab = <img src=x onerror=alert('YWTM_XSS_a1b2c3')>` **raw** (confirmed via `wp post meta get`).
- Plugin's real render path `woocommerce_output_product_data_tabs()` emits the payload
  **UNESCAPED** (`<div class="…ywtm_content_tab"> <img src=x onerror=alert(…)></div>`) → alert fires.
- ⚠ Lab note: this lab runs **WooCommerce 11.0.0-beta.2**, whose block product template bypasses
  classic tabs, so a plain product-page GET does not show it. The plugin renders **only** via the
  classic `woocommerce_product_tabs` filter, so it fires on any classic-tabs store (Storefront / most
  themes). Render proven via the plugin's own tab-output function — a lab render-config quirk, not a
  limit on the bug. `poc.py` PASS.

### Chaining (gate)
- Stored XSS → executes for **all visitors** of any product page, including a **logged-in admin**
  browsing the shop front-end → admin-session JS → create admin / install plugin → **RCE**.
- This is the standard stored-XSS → admin-takeover chain; escalation to admin is **conditional on an
  admin viewing an affected page** (inherent to stored XSS). Attempted + reasoned = gate satisfied.
  Not claimed as unconditional RCE.

### CVE due diligence
| Database | Result |
|---|---|
| NVD / CVE | Only CVE-2024-35698 (different) |
| Patchstack | XSS only ≤ 1.35.0 (Editor+, "via settings", fixed 1.35.1); **0 active for 2.x** |
| Wordfence | Editor+ Stored XSS ≤ 1.35.0 (different) |
| WPScan | ≤ 1.35.0 only |
**Conclusion: NOT duplicate.** Different version (2.x rewrite), lower privilege (Author vs Editor),
different vector (tab content vs settings). **PROBABLY NEW (0-day in latest 2.15.0).**

### Venue
- **Patchstack mVDP — IN** (yith-woocommerce-tab-manager is mVDP registered; contributor+/author in
  scope for mVDP with measurable impact — site-wide stored XSS w/ JS execution qualifies).
- **WPScan — IN.**
- Patchstack standard — OUT (Author > Subscriber/Customer). Wordfence — OUT (Author = mid-level).

### PoC package
`poc/wp_yith-woocommerce-tab-manager_2.15.0_stored-xss/` — submit.md, poc.py, helper.php, VERIFY.md
(`check_poc.py`: 0 errors). CVSS 3.1 **6.4** `AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N`.

## Finding 2 — mapsvg-lite 8.15.0 — Contributor+ SSRF · **CONFIRMED · DUPLICATE**

### Root cause
- REST routes `/collection/<name>/import-csv-url` and `/import-csv`
  (`php/Router.php:410-429`) gated by `current_user_can('edit_posts')` (**Contributor+**).
- `csvUrl` passes only `esc_url_raw` (no internal-host/port block) into
  `wp_remote_get` (`php/Core/CollectionController.php:756`, and :275). The fetch precedes any
  collection validation, so any Contributor triggers it.

### Dynamic verification (engine 3)
- Contributor `ssrf_contrib` POST to `import-csv-url` with `csvUrl=http://internal-secret/secret.json`.
- Internal-only nginx (no published port, unreachable from the host) logged
  `GET /secret.json 200 "MapSVG/8.15.0"` — server fetched the attacker-chosen internal URL. **Blind SSRF confirmed.**

### CVE due diligence — **DUPLICATE**
- **CVE-2026-82852** = *Unauthenticated SSRF in MapSVG ≤ 8.15.0* (Patchstack, published **2026-08-31**,
  CVSS 5.4). Same plugin, same version, same class. The prior session flagged this finding **before**
  that CVE was public (2 days ago); the all-venue dup-check caught it.
- Our variant is **Contributor+** (higher privilege = weaker) than the already-public unauthenticated
  SSRF, in the same version. **Subsumed / duplicate → NOT submitted.** (No PoC package built —
  duplicates are skipped.)

## 5-class coverage
- **XSS:** **1 CONFIRMED NEW** (yith tab-content stored XSS, Author+, site-wide).
- **SSRF:** **1 CONFIRMED but DUPLICATE** (mapsvg import-csv-url, CVE-2026-82852).
- **SQLi / RCE / Object Injection:** 0 actionable across the two re-derived targets (yith plugin-fw
  `call_user_func`/POI leads are admin-gated sanitizer callbacks; mapsvg unauth routes read-only+prepared).
- **BAC/IDOR:** the mapsvg SSRF is itself a Contributor-reachable authz surface; no separate object-access finding.

## Result
**2 carried-in findings finished: 1 CONFIRMED NEW (yith Author+ Stored XSS → Patchstack mVDP + WPScan),
1 CONFIRMED DUPLICATE (mapsvg SSRF = CVE-2026-82852, not submitted). 0 unconditional RCE.**

## Follow-up lead (deferred, NOT confirmed this round) — Author POI via tab content
- The tab data store `read_tab_data()`
  (`includes/data-stores/class-yith-tab-manager-data-store.php:103-108`) runs
  `maybe_unserialize($meta_value)` over **every** tab meta including `_ywtm_text_tab` — the same
  Author-controlled field as the confirmed XSS, stored raw. An Author could store
  `O:…:"Class":…{}` as content; on any tab read (front-end render) it is unserialized →
  **PHP Object Injection reachable by Author**, triggered on every product page load.
- Not confirmed this round: POI impact requires a viable POP gadget chain (WooCommerce/WP) —
  deferred to a follow-up. Distinct from the auto-scan POI candidates (which were `key=id` /
  plugin-internal option keys and closed as FP). Flagged here so it is not lost.

## Gate
`coverage_reconcile.py` — **GATE: PASS** (UNREAD=0, CVE-DD=0, CHAIN=0, SWEEP=2/2).
Targets 2 / Candidates 40 / Confirmed 2 / Manual-FP 38 / UNREAD 0. Entry-point sweep 2/2
(8 entry points, NO-GUARD 0, nopriv+nonce-only 0, unguarded∩sensitive 0). engine7 poi axis 14/14 closed.

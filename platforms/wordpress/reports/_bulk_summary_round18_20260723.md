# Round 18 — 5k–50k random sample diagnosis (gated protocol)

- **Date:** 2026-07-23
- **Pool:** 2,163 in-band (5,000 ≤ installs ≤ 50,000), unscanned → `random.sample(30)`
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep` — **90 candidates** (largest round)
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**

## Outcome (first)

- **2 NEW reviewed findings (not yet dynamically confirmed), kept open as Candidates:**
  1. **wp-linkedin-auto-publish** — authenticated **Missing Authorization + CSRF** (CWE-862/352) on `_dont_share_post_linkedin` post meta.
  2. **related-posts-for-wp** — **reflected XSS** (CWE-79) on the `edit_posts`-level install wizard via `$_GET['step']`.
- **88 pipeline candidates → false positive** + 5 auto-FP solo hits spot-checked (T3) → FP.

## Tiering (all 30 assigned)

- **T1 (full read, 5):** datafeedr-product-sets (surface 75, authz=10/dataflow=17), ibtana-ecommerce-product-addons (authz=13), wp-linkedin-auto-publish, cf7-google-sheets-connector (authz=6), borderless
- **T2 (flow-slice, 10):** google-sitemap-plugin, tablesome, payu-india, google-pagespeed-insights, wpscan, insert-html-snippet, woolementor, related-posts-for-wp, livejournal-importer, wc-fields-factory
- **T3 (recon + spot-check, 15):** incl. elasticpress, media-sync, interactive-geo-maps, disable-wp-rest-api, opening-hours, …

## Finding 1 — wp-linkedin-auto-publish (v8.26)

- **Handler:** `wp_ajax_update_dont_share` → `wp_linkedin_autopublish_update_dont_share_option()` (`wp-linkedin-auto-publish.php:1780`), authenticated (not nopriv).
- **Gap:** **NO `check_ajax_referer`, NO `current_user_can`.** Reads `$post = intval($_POST['postID'])` and `$_POST['dontShareAction']`, then `update_post_meta($post,'_dont_share_post_linkedin','yes')` (update) or `delete_post_meta($post,'_dont_share_post_linkedin')` (else).
- **Impact:** any logged-in user (subscriber+) can set/clear the LinkedIn auto-share suppression flag on **any** post; the missing nonce also makes it **CSRF-able** against an admin. Force-enable or suppress LinkedIn auto-sharing of arbitrary posts (integrity of the share flag). Constrained value. CVSS ~4–5.

## Finding 2 — related-posts-for-wp (v2.3.0)

- **Sink:** `classes/hooks/class-hook-page-install.php:~125` echoes `$cur_step = isset($_GET['step']) ? $_GET['step'] : 1` **unescaped** into HTML attributes: `<div class='rp4wp-step rp4wp-step-<?php echo $cur_step ?>' rel='<?php echo $cur_step ?>'>`.
- **Reach:** the install page is `add_submenu_page('', …, 'edit_posts', 'rp4wp_install', …)` → renders for any **Contributor+**, not just admins. No nonce gates page render.
- **Impact:** crafted `wp-admin/admin.php?page=rp4wp_install&step='><script>…` reflects (single-quote attribute breakout) and executes in the victim's session; an attacker can target any `edit_posts` user, including an admin who clicks the link. CVSS ~6.1 (`AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`).

## Why the 88 were FP (by class)

- **Nonce gated to an admin/nav-menu screen (datafeedr ×32, ibtana ×13, cf7-sheets ×6, wpscan, tablesome oauth):** handlers are nonce-only but the nonce is rendered only on `manage_options` / `edit_product_sets` / `edit_theme_options` / CF7-admin screens — not low-priv reachable. (Same discriminator as rounds 15/17.)
- **Admin-context XSS / literal output (wp-linkedin 7 settings-page echoes, insert-html-snippet, borderless api-settings, wc-fields, livejournal, related-posts internal echoes):** manage_options settings pages, literal `selected`/`nav-tab-active` ternaries, internal ids/nonces. VDP-inadmissible / not reflection.
- **Parameterized SQL / own-data unserialize (payu-india, datafeedr, tablesome):** `$wpdb->prepare(%s)`; `maybe_unserialize` of own post/WC meta.
- **Hardcoded-host outbound / internal redirect (tablesome connector, related-posts nag self-redirect):** vendor connector constant; `admin_url()` targets.
- **Cap-gated, mime-restricted uploads (borderless import `current_user_can('import')`, google-pagespeed nonce+xml-only):** no php, admin-gated.
- **Notice/promo dismissals (woolementor, borderless promo, cf7/tablesome/google-sitemap):** trivial `update_option` cosmetic flags.
- **Registered-method dispatch (wpscan call_user_func):** developer-registered check methods, `method_exists`-guarded, admin+nonce.

## Cumulative (rounds 6–18, ~390 plugins this session)

Findings total: round 15 `wp-scheduled-posts` (CONFIRMED BAC/IDOR), round 16 `music-player-for-elementor` (reviewed blind traversal), round 18 `wp-linkedin-auto-publish` (reviewed missing-auth+CSRF) and `related-posts-for-wp` (reviewed reflected XSS). All are **authenticated missing-authorization / input-validation** bugs in specific under-guarded AJAX/admin-page paths — never unauth RCE/SQLi, never tied to an install band. The dominant FP remains **nonce-gated admin actions**; the discriminator is always whether the nonce/page is reachable below admin.

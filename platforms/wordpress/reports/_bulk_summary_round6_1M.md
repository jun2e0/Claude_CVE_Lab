# Round 6 — Diagnosis Summary (30 plugins, ~800k–1M installs)

- Date: 2026-07-22
- Cohort: top-popular fresh slugs not previously scanned (mostly 1M installs; incl. security plugins)
- Pipeline: engine0 recon + engine1b dataflow + engine2 semgrep + engine4 authz → **engine1 = Claude manual review** (T1 full / T2 flow-slice / T3 spot-check)

## Outcome
**1 non-FP finding** (low severity, plausible/dynamic-pending); everything else well-defended.

| Tier | Plugins | Result |
|---|---|---|
| T1 (full read) | wpvivid-backuprestore(34), ultimate-addons-for-gutenberg(17), all-in-one-wp-security-and-firewall(15.5), gtranslate(14.5), w3-total-cache(11.5) | all FP |
| T2 (flow-slice) | wp-smushit, wp-optimize, one-click-demo-import, google-listings-and-ads, ewww-image-optimizer, instagram-feed, optinmonster, autoptimize, cookie-notice, woocommerce-payments | 9 FP + **1 finding (autoptimize)** |
| T3 (spot-check) | image-optimization, regenerate-thumbnails, sg-security, breadcrumb-navxt, wp-reviews-plugin-for-google, worker, wp-multibyte-patch, maintenance, google-sitemap-generator, safe-svg, smart-slider-3, polylang, redux-framework, imagify, woocommerce-paypal-payments, one-click-demo-import | all FP |

## The one finding — autoptimize 3.1.15.1, unauthenticated open redirect (CWE-601, LOW, plausible)
- `classes/autoptimizeCache.php:709` — `wordpress_notfound_fallback()` (hooked to `template_redirect`, unauth; enabled by default option `autoptimize_cache_fallback`).
- Reads `$_SERVER['REQUEST_URI']`; for a 404 path containing `wp-content/cache/autoptimize` ending in `_<32hex>.(js|css)`, builds `$fallback_target` by preg_replace (greedy `(.*)` preserves the whole prefix) and calls **`wp_redirect($fallback_target,302)` — not `wp_safe_redirect`** (host not validated).
- `GET //evil.com/wp-content/cache/autoptimize/js/x_<32hex>.js` → `Location: //evil.com/...` (protocol-relative, off-site).
- **Precondition:** local `<cachedir>/js|css/autoptimize_fallback.*` must exist. **Residual doubt:** `redirect_canonical` also runs at prio 10 + REQUEST_URI `//host` normalization is server-dependent → needs a lab dynamic PoC to confirm the Location actually goes off-site.
- KB shard: `3614e4d6cf987807`.

## Why the rest were FP (recurring classes, all confirmed by reading the handler body)
- **nopriv + internal cap check** — wpvivid restore handlers re-check `current_user_can('manage_options')`+nonce in-body.
- **hardcoded-host SSRF** — AIOS (pwnedpasswords), ewww (exactlywww), cookie-notice (hu-manity.co), google-listings (WC connect server).
- **integer/esc_sql SQLi** — optinmonster (esc_sql post-types), ewww (`absint` id list).
- **hardcoded/DI callable "RCE"** — wp-smushit (`'file_get_contents'` literal), ultimate-addons (DI option-resolver).
- **custom cap wrapper self-XSS** — instagram-feed builder (`sbi_current_user_can`), various admin debug pages.
- **traversal neutralized** — wp-optimize (`../`→`-` after multi-decode), wp-reviews (tab allowlist), w3tc (md5-sharded fixed filename).
- **trusted-upstream / int header** — woocommerce-payments (WCPay content-type), regenerate-thumbnails (`(int)` header).

## Takeaway
Top-tier (1M-install) plugins — especially security/caching/backup plugins — are exhaustively defended; every engine0 "high-confidence" hit resolved to a known FP class. The sole real defect is a low-severity unauth open-redirect that survives only because the code used `wp_redirect` instead of `wp_safe_redirect`.

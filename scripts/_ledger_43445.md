# VDP round ledger — band 10k-200k, seed 43445 (2026-08-19) — RCE-FOCUSED

User delegated band choice, optimize for RCE. Chose 10k-200k (functional plugins, under-watched). Chaining to RCE required per user.
Backstop signals (non-zero): username-changer surf 20.75 (POI×3, dataflow×2, vdp_high×1, sweep×7); one-page-express-companion 9.5 (POI×1, dataflow×1, vdp_high×1, sweep×7); action-scheduler 4.0 (POI×1, unser×9); facebook-conversion-pixel (sweep 13, NO-GUARD×2, nopriv×6, ajax×13); currency-switcher-woo 3.75 (nonce×1, extract×1, nopriv×1); temporary-login (sweep×6, ajax×6); surbma-magyar-woo (sweep×1).

## Verdicts (running)
| # | slug | ver | read by | verdict | notes |
|---|------|-----|---------|---------|-------|
| 1 | add-admin-css | ? | Wave2 | PENDING | unser×1 (likely FP) |
| 2 | button-visually-impaired | ? | Wave2 | PENDING | cuf×3 |
| 3 | breadcrumb-trail | ? | Wave2 | PENDING | |
| 4 | facebook-conversion-pixel | ? | Wave1 agent | PENDING | 6 nopriv + 13 ajax + 2 NO-GUARD |
| 5 | currency-switcher-woocommerce | ? | Wave1 agent | PENDING | extract, nopriv, Woo price |
| 6 | username-changer | ? | Wave1 agent | PENDING | POI×3 + upload×2 + unser×2 + 7 ajax (TOP) |
| 7 | wordpress-database-reset | ? | Wave1 agent | PENDING | destructive reset + privesc |
| 8 | action-scheduler | ? | Wave1 agent | PENDING | unser×9 + POI (Woo lib) |
| 9 | dash-notifier | ? | Wave2 | PENDING | 403 LOC |
| 10 | one-page-express-companion | ? | Wave1 agent | PENDING | extract×2 + cuf×8 + POI + 7 ajax (importer) |
| 11 | cdn-enabler | ? | Wave2 | PENDING | cuf×2 |
| 12 | jquery-updater | 4.0.0 | INLINE | NO FINDING | jQuery re-register; settings disabled; Settings API |
| 13 | posts-in-page | ? | Wave2 | PENDING | shortcode |
| 14 | wp-force-login | 5.6.3 | INLINE | NO FINDING | template_redirect -> wp_safe_redirect(wp_login_url) (same-host+urlencode); REST auth-gated; no echo |
| 15 | temporary-login | 1.3.0 | Wave1 agent | NO FINDING | create admin-only (nonce+manage_options), role hardcoded 'administrator' (no privesc param); consume token=256-bit CSPRNG random_bytes(32)+site-token, fail-closed; RCE chain only downstream of holding admin/secret-link (intended) |
| 16 | minify-html-markup | 2.1.13 | INLINE | NO FINDING | output-buffer minifier; settings manage_options+wp_verify_nonce, filter_var sanitized; HTTP_HOST sanitize_text_field |
| 17 | classic-editor-addon | 4.4.2 | INLINE | NO FINDING | Gutenberg-disabler; REQUEST_URI esc_url_raw+blocklist->wp_safe_redirect(admin_url); all admin_init/activate_plugins gated |
| 18 | tutormate | ? | Wave2 | PENDING | 407 LOC, cuf×3, LMS |
| 19 | surbma-magyar-woocommerce | ? | Wave2 | PENDING | 200k LOC (vendor?); check non-vendor |
| 20 | tag-pages | 1.0.2 | INLINE | NO FINDING | registers post_tag for pages; no input processing |

## Confirmed findings for engine3/chaining: (none yet)
## RCE chain candidates: (none yet)

# Round 7 — Diagnosis Summary (30 plugins, ~600k–800k installs)

- Date: 2026-07-22
- Cohort: fresh popular slugs (5000+ filter; landed in the 600k–800k tier), not previously scanned
- Pipeline: engine0 recon + engine1b dataflow + engine4 authz (semgrep skipped for speed) → **engine1 = Claude manual review** (T1 full / T2 flow-slice / T3 spot-check)

## Outcome
**0 exploitable findings.** The one candidate (coming-soon path traversal) was dynamically verified at the sink but proved **unreachable dead code** in the Lite plugin. Everything else FP / well-defended.

> **Correction after dynamic verification:** the coming-soon path-traversal SINK is genuinely vulnerable (a mu-plugin unit test read `wp-config.php` via `../`), BUT its only callers (`seedprod_lite_generate_image_open_ai_variations/_edit_image`) are **unregistered, uncalled dead code** in SeedProd Lite — no `add_action('wp_ajax_...')`, no dynamic dispatch, and the JS that references them lives in the shared `seedprod-pro` build path. So it is **not exploitable in the distributed Lite plugin** (would only be live if SeedProd Pro wires these handlers to the same unfixed sink — Pro not in scope). Honest downgrade: informational, not a live vuln.

| Tier | Plugins | Result |
|---|---|---|
| T1 (full) | royal-elementor-addons(100.5), backuply(58), forminator(56), coming-soon(33), mainwp-child(32.5) | 4 FP + **1 finding (coming-soon)** |
| T2 (flow-slice) | tablepress, popup-maker, better-wp-security, premium-addons-for-elementor, woocommerce-gateway-stripe, kadence-blocks, fluentform, the-events-calendar, custom-css-js, duracelltomi-google-tag-manager | all FP |
| T3 (spot-check) | user-role-editor, enable-media-replace, header-footer-code-manager, metform, sucuri-scanner, flamingo, antispam-bee, fluent-smtp + 7 more (surface 0) | all clean |

## The finding — coming-soon (SeedProd Lite) 6.20.5, authenticated path-traversal file read (CWE-22/200, MEDIUM)
- `app/functions-openai.php` — `seedprod_lite_load_image_bytes($image_url)` (AI-image feature, callers at :241 and :437).
- Gate: `check_ajax_referer('seedprod_nonce')` + `current_user_can('edit_others_posts')` → **Editor role** (not unauth).
- `$image_url = sanitize_text_field($_REQUEST['image'])` (does NOT strip `../`). Local branch:
  `$is_local = 0===strpos($image_url,$baseurl); $local_path = str_replace($baseurl,$basedir,$image_url); return file_get_contents($local_path);`
  → only the URL prefix is swapped, `../` survives → `image=<uploads_baseurl>/../../wp-config.php` reads `ABSPATH/wp-config.php` (DB creds + salts).
- Remote branch is safe (`wp_safe_remote_get` blocks SSRF); only the local branch traverses.
- **Impact:** Editor → arbitrary file read → wp-config.php → DB credentials + WP salts → full compromise.
- **Fix:** `realpath()` `$local_path` and require it to start with `realpath($upload_dir['basedir'])` before reading.
- Status: **code-confirmed (high)**; dynamic PoC pending (Docker Desktop was stopped at verification time). KB shard `f35160e3`.

## Why the rest were FP (notable, non-obvious defenses)
- **mainwp-child** — every request authenticated by RSA signature (`MainWP_Connect::auth`) in `parse_init()` before any callable; `eval()`/`unserialize()` operate on post-auth stored options. RCE-by-design behind signature.
- **backuply** — `wp_ajax_nopriv` restore handlers all gate on `backuply_verify_self()` == `RESTORE_KEY` = `bin2hex(openssl_random_pseudo_bytes(32))` (256-bit CSPRNG); config file `<?php exit()`+0600. Even the unauth→admin `creating_session` needs the CSPRNG key + sess_key + 10-min window.
- **royal-elementor-addons** — post-CVE hardened upload (ext whitelist + php/phar/html exclusion + `wp_check_filetype_and_ext` MIME + hardened dir); "XSS" is Elementor template render.
- **forminator / tablepress / better-wp-security / stripe** — DI-callback dispatch, plugin-generated export ZIP, `unserialize(serialize())` deep-copy idiom, `print_r(...,true)` into an exception message — all classic dataflow FPs.

## Takeaway
Mid-tier (600k–800k) plugins carry much larger raw attack surface than the 1M-tier (round 6 top surface 34 vs round 7 top 100.5), but the extra surface is overwhelmingly custom-cap-wrapped, signature-gated, CSPRNG-tokened, or vendor code. The one real defect is a missing `realpath()` containment on an Editor-gated file read — a genuine privilege-boundary crossing (MEDIUM).

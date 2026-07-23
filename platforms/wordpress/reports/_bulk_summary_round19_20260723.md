# Round 19 — 5k–50k random sample diagnosis (gated protocol)

- **Date:** 2026-07-23
- **Pool:** 2,133 in-band (5,000 ≤ installs ≤ 50,000), unscanned → `random.sample(30)`
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep` — 47 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**

## Outcome (first)

- **0 new findings.** All **47 pipeline candidates → false positive** (each read, rationale in KB `failed/`), plus the T3 auto-FP solo hits spot-checked → FP.

## Tiering (all 30 assigned)

- **T1 (full read, 5):** mailoptin (surface 23.5), editorial-calendar, yith-woocommerce-order-tracking, yith-woocommerce-subscription, my-calendar
- **T2 (flow-slice, 6):** variation-swatches-for-woocommerce, disable-dashboard-for-woocommerce, ag-custom-admin, clever-fox, ga-in, responsive-lightbox-lite
- **T3 (recon + spot-check, 19):** incl. wpremote, genesis-custom-blocks, debug-bar, wp-ses, wp101, spam-destroyer, lightbox-photoswipe, …

## Notable review targets (all FP)

- **my-calendar (public print view):** `my_calendar_print()` on `template_redirect` (`?cid=mc-print-view`) is unauth, but every `$_GET` param is `sanitize_text_field`'d, the calendar body is `echo wp_kses(my_calendar(...), mc_kses_elements())`, the return URL is `esc_url()`, and `$_GET['href']` is validated to the `home_url()` host. SSRF candidate is a one-time remote-image validation of an **author-set** event image (event-creation cap). No unauth reflection.
- **mailoptin nopriv connect (`wp_ajax_nopriv_mailoptin_connect_process`):** it CAN install a plugin, but is gated by `hash_equals(get_option('mailoptin_connect_token'), $_REQUEST['oth'])` — a server-generated one-time handshake token (empty → bail, deleted after use). An unauth attacker cannot supply a matching token → unreachable. The 15 mailoptin XSS are admin `SettingsPage` internal menu vars / connected-service list names (admin-context).
- **ag-custom-admin settings import:** `fopen/fread($_FILES[...]['tmp_name'])` (upload temp path, scanner LFI misclassification) reached only via `verifyPostRequest()` → `current_user_can('manage_options')` + `wp_verify_nonce($_POST['_agca_token'],'agca_form')`.
- **YITH order-tracking + subscription (10):** plugin-fw (`class-yit-metabox` sanitize-callback DI gated by `edit_post`; onboarding/toggle nonce; gutenberg do_shortcode) — identical to rounds 15–18.
- **Escaped / literal / WP-core output:** clever-fox CPT metabox `esc_attr`; ga-in / variation `selected()` & literal ternaries; responsive-lightbox `submit_button()`; editorial-calendar numeric option prefs into admin JS; disable-dashboard `print_r($_FILES)` only under `WP_DEBUG`.

## Cumulative (rounds 6–19, ~420 plugins this session)

Findings total: round 15 `wp-scheduled-posts` (CONFIRMED BAC/IDOR), round 18 `wp-linkedin-auto-publish` (CONFIRMED missing-auth+CSRF), round 16 `music-player-for-elementor` (reviewed blind traversal). One round-18 candidate (related-posts reflected XSS) was **retracted by dynamic verification** (nonce-gated). Round 17 and 19 = 0. The invariant holds: real bugs are authenticated missing-authorization in specific under-guarded AJAX paths; the dominant FP is **nonce/cap-gated admin actions**, and the sole discriminator is whether the nonce/page is reachable below admin.

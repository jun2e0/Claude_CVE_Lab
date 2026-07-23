# Round 15 — 5k–50k random sample diagnosis (gated protocol)

- **Date:** 2026-07-23
- **Pool:** 2,250 in-band (5,000 ≤ installs ≤ 50,000), unscanned → `random.sample(30)`
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep`
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)** — every pipeline candidate closed or kept-reviewed.

## Outcome (first)

- **1 NEW CONFIRMED finding (engine3 dynamic):** `wp-scheduled-posts` 5.3.2 (free) — authenticated **Broken Access Control / IDOR** (CWE-862). Dynamically reproduced in local Docker; PoC package built at `poc/wp_wp-scheduled-posts_5.3.2_authenticated-bac-idor-social-meta/`.
- **66 pipeline candidates → false positive** (each read, rationale recorded in KB `failed/`).
- **10 auto-suppressed authz/dataflow solo hits** spot-checked (T3) → all FP.
- No clean unauth RCE/SQLi/SSRF.

## Tiering (all 30 assigned)

- **T1 (full read, 5):** uncanny-learndash-toolkit (21.0), automattic-for-agencies-client (15.0), nimble-builder (14.0), yith-woocommerce-affiliates (11.5), wp-video-lightbox (7.5)
- **T2 (flow-slice, 6):** ip-geo-block, top-10, nif-num-de-contribuinte, real-time-auto-find-and-replace, wp-scheduled-posts, wp-persian
- **T3 (recon + spot-check, 19):** remaining, incl. companion-auto-update, fluent-boards, shiprocket, woocommerce-pagseguro, custom-payment-gateways-woocommerce, wpvulnerability, action-scheduler, protect-uploads, insert-pages, enlighter, bricksable, …

## The finding — wp-scheduled-posts (Elementor panel, free v5.3.2)

- **Entry:** `add_action('wp_ajax_wpsp_el_editor_form', [$this,'wpsp_el_tab_action'])` (`includes/Admin.php:42`) — authenticated, not nopriv.
- **Only gate:** `check_ajax_referer('wpsp-el-editor','wpsp-el-editor')` (Admin.php:1251). **No `current_user_can('edit_post',$id)`.**
- **Sink:** `update_post_meta($args['id'], '_selected_social_profile' | '_facebook_share_type' | '_linkedin_share_type' | '_pinterest_share_type' | …)` with `$args['id'] = $_POST['id']` (attacker-chosen post), Admin.php:1403/1410/1418/1426/1434…
- **Nonce reachability:** the `wpsp-el-editor` nonce is emitted by `wp_nonce_field('wpsp-el-editor')` on the `elementor/editor/footer` hook (Admin.php:462). It is **not post-bound**, so any user with `edit_posts` + Elementor editor access can mint it and reuse it against arbitrary post IDs.
- **Preconditions:** Elementor active + attacker authenticated with `edit_posts` (Author/Contributor-with-Elementor).
- **Impact (honest):** cross-post write of *constrained* values (literals `custom`/`default`; `_selected_social_profile` = filtered subset of the site's own configured social profiles). Integrity-only tampering with other users' social-share config — **not** RCE/SQLi. CVSS 3.1 **4.3** (Medium) `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N`, CWE-862.
- **Status: CONFIRMED (engine3).** Local Docker repro: Author `rtauthor` (`current_user_can('edit_post',59)=false`) scraped a real `wpsp-el-editor` nonce from the Elementor editor footer of their own post, POSTed `wpsp_el_editor_form` with `id=59` (admin-owned) → handler returned `{"success":true,"id":59}` and `_facebook_share_type`/`_linkedin_share_type` on post 59 went empty→`custom`, owner unchanged. KB shard `a4ed7eb16a2ea913` → status=Confirmed. PoC package (4 files) under `poc/`.
- **Lab note:** wp-scheduled-posts bundles Composer libs (symfony/guzzle/league) that redeclare-conflict with other active plugins → won't co-activate in the crowded lab; verified in an isolated set (Elementor + target only), then the lab's original 17-plugin active set was restored.

## Why the other 66 were FP (by class)

- **Vendored SDK (automattic-for-agencies-client ×7):** all in `jetpack_vendor/` — signed WPCOM `wp_remote_request`, `validate_file()`-allowlisted sync file ops, tracks/identity-crisis internals. Not attacker-reachable.
- **unserialize of own stored data (nimble-builder ×3):** `maybe_unserialize($post->post_content)` of the plugin's own NIMBLE_CPT section posts.
- **WP temp-path file op (nimble-builder ×2):** `@unlink(download_url() tmp)`.
- **Developer-defined callback DI (nimble czr-base-fmk, top-10 metabox-api, yith metabox, real-time CustomAjax, ip-geo-block hook loader):** `call_user_func($registered_or_field_callback, $value)` — callable is developer/registered data, gated by cap+nonce.
- **Upload tmp_name reads (top-10 import/csv):** `file_get_contents/fopen($_FILES[...]['tmp_name'])`, manage_options+nonce.
- **Log-injection neutralized on output (ip-geo-block logs):** `array_map('esc_html',$row)` in `format_logs()`.
- **Admin/self-context XSS & literal output (uncanny walker/login-labels/config, wp-video-lightbox `checked`, wp-persian nav-tab, admin-tabs):** literal ternaries, admin-set settings labels, int ids — VDP-inadmissible / not request-reflected.
- **setcookie header_injection (uncanny password-reset):** PHP url-encodes cookie value; reached only after valid reset key. Core-equivalent.
- **Trivial self-scoped / admin-nonce authz (nif nag dismiss, yith onboarding/toggle, uncanny reporting toggle):** nonce rendered only to admins and/or self-scoped `update_user_meta(get_current_user_id())`; negligible impact.

## Cumulative (rounds 6–15, ~300 plugins this session)

First CONFIRMED new finding of the multi-round sweep: **wp-scheduled-posts authenticated BAC/IDOR** (this round). Consistent with the thesis that on WP.org's hardened popular plugins the real bugs are **missing-authorization / IDOR** patterns invisible to taint (also earlier metasync BAC), not unauth RCE/SQLi and not tied to any install band. The 3-tier + coverage-gate protocol surfaced it via the authz recon signal on a T2 plugin, and manual review (Claude=engine1) distinguished it from the 66 same-round FPs by tracing the nonce's reachability + the missing `edit_post` check.

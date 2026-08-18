# Batch2 3-Round VDP Diagnosis — band 1,000–100,000 installs (2026-08-18, second run)

Seeds 50054 / 50055 / 50056 · 60 picked (59 scanned; 404-redirected deduped from R3) · engine1 deep-review
fan-out + manual reads + H-7c sweep · all 3 rounds coverage_reconcile **GATE PASS**.

## Confirmed (1)

### sight ≤ 1.1.8 — Unauthenticated non-public post disclosure via portfolio-more-posts REST route
- **B2R3**, latest version. CWE-862/639. **CVSS 5.3** (AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N).
- Open REST route `POST /wp-json/sight/v1/portfolio-more-posts` (`permission_callback => return true`) merges
  attacker `query_data.query_vars` straight into `new WP_Query()` with NO `perm=>'readable'`
  (render/sight-load-more.php:206/239). WP core then returns non-public statuses without an author restriction.
- **Dynamically confirmed**: unauth POST returned per-status entry counts publish=1, **draft=1, private=1,
  trash=8**, draft+private+pending+future=2 — while WP core `wp/v2/posts?status=draft` (unauth) returns HTTP 400.
- **Chain**: attacker controls the full WP_Query arg array (target a specific draft via `p=<id>`, `s=` search,
  `post_type=` the portfolio CPT whose items carry featured media -> image+title+permalink render). No SQLi
  (WP_Query structures args), no write. Ceiling = unauth enumeration/disclosure of non-public content (C:L).
- ⚠ **CVE due diligence — NOT a clean new 0-day (incomplete_fix of CVE-2024-9025).** CVE-2024-9025 (sight ≤1.1.2,
  `handler_post_title`, Elementor-gated, exposes non-public post titles) IS patched in 1.1.8
  (elementor/helper.php:85 now runs check_ajax_referer + current_user_can('read_post')). But the vendor left this
  sibling REST endpoint (portfolio-more-posts) unguarded, and it needs no Elementor. Same CWE/impact class,
  different unpatched endpoint. **Reference CVE-2024-9025 as related prior art before any submission.**
- **Venue**: Wordfence (Content Disclosure (Private Content)) + WPScan. Patchstack OUT (its WHAT-WE-REJECT list
  names "Sensitive data exposure" and "enumeration").

## Real but deprioritized (WPScan-tier, documented not packaged)
- **acf-cpt-options-pages** (B2R2) — CSRF (missing nonce) on the manage_options settings save
  (`update_option('acf-cpt-archives', $_POST['cpts'])`) chains to stored XSS (`value="$sub"` unescaped, :55).
  Real, but requires tricking a logged-in admin (CSRF) and fires in admin context -> WPScan-tier.
- **author-avatars** (B2R1) — user bio output via `wpautop()` (unescaped) at UserList.class.php:614; a low-priv
  user's `<script>` bio renders only if an admin enables show_biography + includes that role. Conditional -> WPScan-tier.

## Cleared by manual read (sweep flagged, engine1 cleared)
- **wp-user-switch** — `wp_set_auth_cookie($id)` is gated by login + nonce + caps-count(target ≤ switched-from,
  via wp_validate_auth_cookie'd cookie); no switch-up to admin. FP.
- **log-http-requests** — `ORDER BY $orderby` is in_array-whitelisted + sanitize_sql_orderby + manage_options. FP.
- **user-spam-remover** — `LIMIT $limit` is (int)-cast + manage_options/remove_users gated. FP.
- **thinkrank** (MCP/AI, 22 entry points), **zoho-marketinghub**, **recurio** — all fixed-destination / prepared /
  ownership-checked / Safe_Unserializer-hardened. FP.

## Five-class coverage (all 60 plugins)
- **SSRF**: 0 eligible (fixed vendor/allowlisted destinations: openai/openrouter/google/zoho/ippanel/amazon-admin).
- **SQLi**: 0 real (2 sweep hits whitelisted/int-cast + admin-only).
- **XSS**: 2 conditional/CSRF-gated (acf-cpt, author-avatars, christmasify admin-only); no unauth site-wide JS-exec.
- **RCE / POI**: 0 (Safe_Unserializer / plugin-owned cache / vendor blobs).
- **Upload**: 0 (OCDI/meks sideload admin-gated).
- **BAC**: 1 confirmed B-type (sight unauth disclosure); A-type (wp-user-switch etc.) gated.

## Gate status
- B2R1 (50054): Targets 20 / Confirmed 0 / Manual-FP 53 / UNREAD 0 -> PASS
- B2R2 (50055): Targets 20 / Confirmed 0 / Manual-FP 53 / UNREAD 0 -> PASS
- B2R3 (50056): Targets 19 / Confirmed 1 / Manual-FP 15 / UNREAD 0 -> PASS

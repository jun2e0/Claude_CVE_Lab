# mVDP Round — 2026-09-01 07:31:58 (mVDP mode)

**Mode:** mVDP (targets from Patchstack managed-VDP directory, `mvdp_scope.json` fetched 2026-08-28, 1226 programs)
**Selection:** `pick_targets.py --count 10 --random --seed <random> --mvdp --auto` → floor installs>=1, order=random
**Targets:** 10 (9 plugins + 1 theme) — engine1 fanned out to 10 parallel subagents (mVDP opt-in), each doing `grep -rn` source read + VDP-class targeting (§H / §H-7).
**Result:** 10 audited, **0 confirmed**, 0 candidates from automation (all surface=0.0), 0 candidates surviving manual read.

## Per-target verdicts (engine1 manual, subagent fan-out)

| # | Target | Ver | installs | Verdict | Basis |
|---|--------|-----|---------|---------|-------|
| 1 | flexible-cookies | 1.2.8 | 4,000 | NO CANDIDATE | All state-changing paths `manage_options`+nonce; unauth paths only read admin-controlled settings, escaped. No SQLi/RCE/POI/SSRF, no unauth sink. |
| 2 | simple-google-maps-short-code | 1.8.3 | 3,000 | NO CANDIDATE | `[pw_map]` reads no request params; address whitelisted, coords `esc_html`, map_options `wp_json_encode` HEX flags. Geocode host hardcoded (no SSRF). Vendor AJAX nonce+cap gated. |
| 3 | bdvs-password-reset | 0.0.17 | 900 | NO CANDIDATE | 3 unauth REST endpoints but reset code = `random_int()` len-8/90-char alphabet, strict `!==` compare, code bound to user's email meta, 3-attempt cap + expiry. Only user/email enumeration + unthrottled reset mail (low-impact, CIA floor unmet). |
| 4 | panorama-block | 1.2.1 | 700 | NO CANDIDATE | Only AJAX (`pnbSaveUninstallOption`) is authed + `wp_verify_nonce` + `manage_options`; render_callback echoes all escaped; panorama URLs consumed client-side by three.js (no server fetch → no SSRF). |
| 5 | yoast-comment-hacks | 2.1.6 | 500 | NO CANDIDATE | Zero `$wpdb`; AJAX `ch_remove_comment_url` has nonce + `edit_comment`; `forward_comment` nonce only mintable by `edit_comments` users (no cross-priv reach); email features are client-side `mailto:`. |
| 6 | popular-products-block | 2.0.1 | 300 | NO CANDIDATE | AJAX authed+nonce+cap; render uses `wc_get_products` with typed/fixed args (no SQLi); all echoes escaped incl. `wp_kses([])` on generated CSS; shortcode `[wppb]` enforces per-status read caps (no IDOR). |
| 7 | 9mail-wp-email-templates-designer | 1.1.4 | 200 | NO CANDIDATE | 3 AJAX handlers all `edit_posts`+nonce (`emtmpl_nonce`); `wp_mail` headers hardcoded (no header injection); template includes hardcoded paths (no LFI); `json_decode(...,true)` arrays only (no POI). Nonce only localized on editor screens. |
| 8 | taina (theme) | 0.2.8 | 30 | NO CANDIDATE | Pure FSE theme; **zero** request superglobals across 31 files; no AJAX/`$wpdb`/eval/dynamic include; block-filter/tainacan echoes fed by integer IDs / registered taxonomy slugs, not request input. Missing ABSPATH guards = hardening nit only. |
| 9 | omnisend-for-ninja-forms-add-on | 1.2.1 | 10 | NO CANDIDATE | Thin connector, no self-owned AJAX/REST/admin_post; NF submit → sanitize → forward to fixed Omnisend host (no local sink, no SSRF). `${$field}` driven by fixed whitelist. |
| 10 | omnisend-for-surecart-add-on | 1.1.1 | 10 | NO CANDIDATE | One-directional sync; no `register_rest_route`/`wp_ajax`/webhook/`$wpdb`; hooks are SureCart server-side model events; settings via WP Settings API (nonce+`manage_options`); cookies sanitized, only emitted outbound. |

## VDP-class coverage (all five classes read, per target — "0 candidate" ≠ "not looked")
- **SQLi:** looked at all 10 — no `$wpdb` string concatenation from request input anywhere (most targets have zero `$wpdb`).
- **RCE / PHP Object Injection:** looked — no `eval`/`unserialize`/`call_user_func`/dynamic include of user input; `json_decode(...,true)` (arrays) where deserialization occurs.
- **SSRF:** looked — outbound requests use hardcoded vendor hosts (Google Geocode, Omnisend SDK, VillaTheme feed); no attacker-controlled URL reaches `wp_remote_*`/`curl`.
- **XSS:** looked — output consistently `esc_*`/`wp_kses`/`wp_json_encode`; low-priv/unauth reflection paths not found.
- **BAC (A/B):** looked — no B-type (unauth/low-priv → sensitive sink). A-type mutations all `manage_options`/`edit_posts`+nonce.

## Notes
- Backstops engine2 (semgrep) + engine7 (axes) ran (not disabled). engine8 sweep found 0 NO-GUARD / 0 unguarded+sensitive across all targets.
- No confirmed vulnerability → no PoC package, no engine3 dynamic confirmation, no engine6 CVE diligence required (nothing to deconflict).
- Lab hygiene: no plugins activated, no mu-plugin helpers created, no `/etc/hosts` pins, no test posts — nothing to clean up this round.

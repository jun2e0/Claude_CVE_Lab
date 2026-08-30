# mVDP Round Narrative — 2026-08-31 07:40:00

- **Mode:** mVDP (multi-agent fan-out; 10 targets picked from Patchstack managed-VDP directory)
- **Selection:** `pick_targets.py --count 10 --random --seed 31342 --mvdp --auto`
  - No band asked (mVDP rule — curated 1.2k list). Default floor `installs>=1`.
  - mVDP scope: 1226 programs (fetched 2026-08-28).
  - Coverage note from picker: **10/34 targets** in the installs>=1 pool at this seed (random order).
- **Scan backstops (bulk_scan, all engines on):** engine0/1b/2(semgrep)/4(authz)/7(axes)/8(sweep). Summary: `_bulk_summary_20260831_073308.md`.
- **engine1 (manual read):** all 10 targets fanned out to subagents, each doing full `grep -rn` source reads targeting VDP classes (§H / §H-7). Surface score was NOT trusted — every target read regardless (per VDP/mVDP discipline).

## Result: 10 targets, **0 confirmed**, 10 axis-FP (clean)

No confirmed vulnerability → no dynamic confirmation (engine3), no chaining gate, no CVE due-diligence gate, no PoC, no submission. Nothing installed into the lab; no cleanup artifacts.

## Per-target verdicts

| # | slug | ver | installs | verdict | note |
|---|------|-----|----------|---------|------|
| 1 | zalomeni | 2.0.1 | 6000 | CLEAN | No unauth/low-priv surface. Only input path is Settings API (manage_options+nonce). 2.0.0 was a security-hardening release; nothing regressed. |
| 2 | website-accessibility | 1.5.1 | 200 | CLEAN | Triage candidate (surface 4.0) **refuted**: REST `save_preference` gated `is_user_logged_in` but writes only caller's own user_meta (no IDOR); admin `?stats=true` branch has explicit `manage_options`. Public usage-counter POST needs `wp_rest` nonce + writes only `absint()` ints. Evidence of prior hardening pass. |
| 3 | acknowledgify | 1.1.5 | 100 | CLEAN | All writes manage_options+nonce; import uses `json_decode` (not unserialize→no POI) + allow-list sanitizer. humans.txt served text/plain+nosniff. |
| 4 | easy-youtube-gallery | 1.0.5 | 500 | CLEAN | Only surface is shortcode; every attr whitelisted/int-cast/`sanitize_key`/`esc_html`. Video IDs regex `^[A-Za-z0-9_-]{11}$`. No URL-fetch (no SSRF). |
| 5 | tabbed-contents | 1.2.2 | 800 | CLEAN | Block render callbacks re-escape all attrs (`wp_kses_post`/`esc_html`/`esc_attr`); CSS-injection only (no `</style>` breakout), contributor-gated → below CIA floor. Shortcode `[tabbed]` honors post visibility (no IDOR). iframe/srcdoc KSES expansion can't resurrect tags stripped at save. |
| 6 | download-monitor-cors | (single-file) | 80 | CLEAN | Reads **no** request input. ACAO comes from stored admin option, no Origin reflection, **no `Access-Control-Allow-Credentials`** → default `*` not exploitable as insecure CORS. No file/db/SSRF surface. |
| 7 | yith-maintenance-mode | 1.10.4 | 5000 | CLEAN | No AJAX/REST/upload handler. Sole write path = core `options.php` (manage_options+nonce). Two admin-only, non-CSRF-reachable sinks noted (skin-value LFI via `update_option_*` hook; CSS-only unescaped splash output) — both require trusted admin+nonce → out of mVDP scope. |
| 8 | subre-product-subscription-for-woo | 1.0.12 | 200 | CLEAN | **Biggest/highest-value target (53 files, WC subscriptions).** No `wp_ajax_*` and no REST routes at all. Cancel/renew gated by nonce + `cancel_order` cap + `hash_equals(order_key)`; view gated `view_order`; all pricing derived server-side from product meta. No customer IDOR / order/price tampering. Only raw SQL is `$wpdb->prepare`d. |
| 9 | wp-flipclock | 1.10.1 | 600 | CLEAN | Only surface is `[flipclock]` shortcode; all 8 attrs `esc_attr()` (seconds `intval`). Stored-XSS of the 1.8/1.9/1.10 family is patched. Residual CSS-injection via `name` when `hidelabel=true` — contributor-gated, CSS-only → below floor. |
| 10 | free-shipping-hide-other-methods-woo | 3.0 | 200 | CLEAN | Zero custom input handling (0 superglobal reads). Extends WC shipping classes; settings save delegated to WC core (manage_woocommerce+nonce). Only `$wpdb` call `%d`-parameterized. Dynamic `new $class()` keyed from WC's registered whitelist. |

## Five-class coverage (round-level)

- **SQLi:** candidates 0 — inspected raw `$wpdb` in subre (#8, prepared) and free-shipping (#10, `%d`). No injection.
- **RCE / PHP Object Injection / arbitrary upload:** candidates 0 — no `eval`/`system`/`unserialize` on request data across all 10; no custom file-upload handler (yith uses WP media library JS).
- **SSRF / arbitrary file read/LFI:** candidates 0 — no request-controlled outbound fetch. One admin-only skin-include (#7) noted, not reachable below trusted admin+nonce.
- **XSS (unauth/contributor):** candidates 0 that qualify — three sub-threshold CSS-injection observations (#5, #7, #9), all contributor-gated + no HTML/script breakout → below measurable-impact bar.
- **BAC / IDOR (A & B type):** candidates 0 — subre (#8) and website-accessibility (#2) both bind actions to object ownership (`hash_equals` order_key / own user_meta); no unauthenticated sensitive-sink reach anywhere.

## Notes

- Multiple targets were **post-hardening versions** (zalomeni 2.0.1, wp-flipclock 1.10.1, website-accessibility 1.5.1, yith 1.10.4) — the historical XSS/injection classes these plugin families were known for are already fixed in the current releases picked. This is expected for an mVDP-registered, actively-maintained set.
- Round consumed ~0.79M subagent tokens across 10 fan-out reads (10 × ~70–120k).

# Round Report — 20261210 (VDP mode, round 3)

- Mode: **VDP** (`--vdp`, 3-year freshness), 1 round, **10-agent fan-out** engine1
- Band: installs **10000–100000** (user's call, same band, third consecutive round)
- Picker: `pick_targets.py --count 10 --min 10000 --max 100000 --random --seed 915744 --auto --vdp`
  - freshness [VDP]: `--max-age-years 3` → keep last_updated >= 2023-12-10; **dropped 0 stale + 0 unknown-age**
  - **auto top-up:** only 8 unscanned left in band → topped up with 1372 `rescan:updated-upstream`
  - pool: 10/1380; directory cache reused (`popular_60_pp250_band10000.json`, age 5.6h < ttl 6.0h)
- Bulk scan: all backstops ON (engine0/1b/2/4/7/8). Log: `_bulklog_20261210_vdp3.txt`. Candidates: 69; x-ver FP 31.
- engine1: **10 subagents, one per target**, independent `grep -rn` surface rebuild + VDP-class targeting. The fan-out hit the account 5-hour limit twice mid-run (temporary-login finished on run 1; the other 9 were **resumed** via SendMessage after reset). Three targets with the only genuine unauth/low-priv write surfaces (presto-player nopriv analytics ×2, wpematico contributor import, publishpress contributor self-profile) got a **second deep-trace pass** to the sink before being closed.

## Result: 10 targets, **0 confirmed**

| plugin | ver | top scanner leads | fan-out verdict |
|---|---|---|---|
| wpematico | 2.9.3 | SSRF, stored XSS, dataflow×7, vdp×10 | CLEAN — SQLi all prepared; SSRF `check_feed_url` blocks local/private IPs on every redirect hop (admin-only reach anyway); POI sink defanged by `htmlspecialchars` before `maybe_unserialize`. **Contributor→Admin stored-XSS deep-traced → FP:** save-time clamp `campaign_unfiltered_html = current_user_can('unfiltered_html')` (functions:3363) forces kses-at-insert for low-priv; log + preview surfaces independently kses'd (preview:214, log:3675) |
| presto-player | 4.5.10 | REST, 3 unauth nopriv, dataflow×4 | CLEAN — 18 REST routes guarded; OAuth/MCP by design (PKCE-S256, exact redirect_uri match, rate-limited DCR); PluginInstaller pinned to ALLOWED_PLUGINS map; abilities default-deny + per-object edit_post. **2 unauth nopriv analytics deep-traced → FP:** progress_percent & daily_views `(int)`/`absint` every param, sink is `do_action`/`set_transient` (no `$wpdb` write), no echo |
| ip-location-block | 1.4.3 | poi×2, sqli×1, upload×3 | CLEAN — all engine7 crosshair FP: REST 40+ routes single `manage_options` gate; unserialize `allowed_classes=>false` / internal stat table; SQL prepared (only `$wpdb->prefix` interpolated); `$_FILES` read-only (block feature); the 2 unauth front-end `include` paths not request-controllable (fixed dropin + theme response-code file). Residual: X-Forwarded-For trust = control-bypass, not VDP class |
| cookie-script-com | 1.4.4 | dataflow×5, vdp_high×5 | CLEAN — every sink `manage_options`+nonce; SSRF host regex-locked to `*.cookie-script.com` + `wp_safe_remote_get`; banner `src` regex-locked; no SQL/unserialize/upload; options are JSON not serialized |
| top-10 | 4.7.4 | dataflow×2, vdp×1 | CLEAN — unauth tracker/counter `absint`s every id + `$wpdb->prepare`/`insert`; ORDER BY whitelisted; POI on trusted post_meta; `referrer_host` (deliberately unsanitized) is dropped by free build's `record_view` (Pro-only path) |
| tuxedo-big-file-uploads | 2.2.3 | dataflow×3, xss×1 | CLEAN — chunk upload = `upload_files` (Author+) + `media-form` nonce; chunk filename sha1-hashed (no traversal); `.part` temp + index.php guard; final file deferred to core `media_handle_upload`/`wp_check_filetype_and_ext`, no upload_mimes loosening. n-day note: 2.2.3 patched 2 size-limit bypasses → ≤2.2.2 engine5 (availability only) |
| ultimate-dashboard | 4.0.1 | high_risk×1, xss×2 | CLEAN — no REST/nopriv/shortcode; 11 AJAX all nonce+manage_options; unserialize `allowed_classes=>false`; 2 XSS sinks admin-authored + `sanitize_css`/`wp_kses`; login-redirect REQUEST_URI compared-only + `wp_safe_redirect`. Residual: global `allow_iframes_in_html` widens kses on admin GET but srcdoc disallowed + src protocol-filtered |
| publishpress-authors | 4.20.1 | authz×1, xss×1 | CLEAN — orderby `sanitize_sql_orderby`+prepare, ids `intval`, search `prepare LIKE %s`; every AJAX nonce+cap (ppma_* caps); fields `wp_kses_post`/`sanitize_text_field`/`esc_url_raw` at input. SUSPECT→static-closed: contributor self-profile (map_meta_cap downgrade) can write display_name which is **raw-echoed** at `authors_index.html.php:37`, but tag-stripped at write — see residual #1 |
| woo-photo-reviews | 1.2.34 | upload×1 | CLEAN — guest review-photo upload gated by 4 layers (ext regex + client MIME + finfo content check + `media_handle_upload` mimes override), default image-only (no svg); IDOR blocked by `_wcpr_upload_token` `hash_equals` binding; output `wp_kses`; filter params → WP_Comment_Query fixed meta keys |
| temporary-login | 1.3.0 | (surface 0.0) | CLEAN — token = 256-bit CSPRNG hex, DB exact-match lookup (no timing oracle); create path `manage_options`+nonce, role hardcoded `administrator` (not attacker-influenceable); unauth `init` revoke/info run only after a valid token resolves |

## 5-class + BAC coverage (sign-off)
- **SSRF:** reviewed (wpematico feed-fetch w/ private-IP block per hop, cookie-script host-locked, presto remote media wp_safe_remote, ip-location hardcoded providers) — all guarded / admin-only / host-locked
- **XSS:** reviewed (wpematico import, ultimate-dashboard widget/css, publishpress author fields, woo-photo review body, cookie-script banner) — kses/esc at output or tag-stripped at input; one raw echo (publishpress:37) fed only tag-stripped data
- **SQLi:** reviewed (top-10 tracker, publishpress get_all_authors, ip-location logs, presto Model, wpematico) — prepared / absint / sanitize_sql_orderby + whitelist throughout
- **RCE / file upload:** reviewed (tuxedo chunk, woo-photo guest, presto sideload, wpematico settings-import) — core `media_handle_upload` / MIME+ext gated / admin-only
- **POI:** reviewed (ip-location, ultimate-dashboard, wpematico, top-10) — `allowed_classes=>false` / htmlspecialchars-defanged / trusted DB data
- **BAC / missing-auth:** reviewed (publishpress map_meta_cap, presto OAuth abilities, woo-photo upload-token IDOR, temporary-login) — ownership/cap-checked or token-bound

## Residuals (static-closed; #1 is the engine3 candidate)
1. **publishpress-authors** — Contributor (via `map_meta_cap` downgrade `ppma_manage_authors`→`ppma_edit_own_profile`) can edit their OWN author term; `display_name` is echoed **raw** at `authors_index.html.php:37` (`echo $author->display_name`, phpcs OutputNotEscaped). `Author::__get('display_name')` resolves to the term **`name`** field (Author.php:489). **engine3 DYNAMICALLY CONFIRMED CLEAN-FP (2026-12-10, lab):** installed+activated publishpress-authors, drove both write paths with `<img src=x onerror=alert(1)>`:
     - (A) attacker path (edit-tags `$_POST['name']` → core `wp_update_term`): WP core `pre_term_name` kses strips the whole tag (img not in comment-allowed set) → empty → `wp_update_term` returns `WP_Error "A name is required for this term."` → **name never changes**, no `<` stored.
     - (B) plugin guest path (`sanitize_text_field`, Author_Editor.php:866/1317): payload → `""` → empty name rejected.
     Both store no angle bracket; since the sink echoes the stored term name verbatim, there is no value that reaches line 37 with a live tag. Lab cleaned (plugin removed, test term deleted, 0 active plugins).
2. **ip-location-block** — X-Forwarded-For/client-IP header trust could bypass the country/IP block if the deployment trusts proxy headers without an allowlist (security-control bypass, not a VDP memory/injection class).
3. **ultimate-dashboard** — `allow_iframes_in_html` widens kses post-context site-wide on admin GET; not XSS (srcdoc disallowed, src protocol-filtered), benign iframe embed only.

## Next
Clean VDP round — **0 confirmed, now including an engine3 dynamic pass on the one concrete lead** (publishpress-authors display_name raw echo → confirmed CLEAN-FP, see residual #1). No PoC/venue/CVE 실사. Lab returned to baseline (0 active plugins).

# Round Report — 20261210 (VDP mode, round 2)

- Mode: **VDP** (`--vdp`, 3-year freshness), 1 round, **10-agent fan-out** engine1
- Band: installs **10000–100000** (user's call, same band as prior round)
- Picker: `pick_targets.py --count 10 --min 10000 --max 100000 --random --seed 672053 --auto --vdp`
  - freshness [VDP]: `--max-age-years 3` → keep last_updated >= 2023-12-09; **dropped 0 stale + 0 unknown-age**
  - **auto top-up:** only 8 unscanned left in band → topped up with 1382 `rescan:updated-upstream`
  - pool: 10/1390; directory cache reused (`popular_60_pp250_band10000.json`, age 0.6h < ttl 6.0h, 3000 plugins)
- Bulk scan: all backstops ON (engine0/1b/2/4/7/8). Log: `_bulklog_20261209_vdp2.txt`. Candidates: 135.
- engine1: **10 subagents, one per target**, independent `grep -rn` surface rebuild + VDP-class targeting. NOTE: the fan-out was interrupted mid-run by the account's 5-hour usage limit and **resumed** after reset (2026-12-10) via SendMessage — all 10 delivered final reports.

## Result: 10 targets, **0 confirmed**

Every candidate resolved to FP / admin-nonce-gated / vendored-framework / escape-neutralized / dead code. Several targets are notably hardened or remediated builds.

| plugin | ver | top scanner leads | fan-out verdict |
|---|---|---|---|
| zero-bs-crm | 6.8.7 | unauth upload, portal AUTH_BYPASS, SSRF×3, LFI×3 | CLEAN — portal detail-save `wp_set_password` gated by nonce + `customer_id == portal_contact_id_for_user` (own pw only); IDOR blocked by `jpcrm_can_wp_user_view_object` (anon reject, draft block, assigned-contact match) + brute-force guard; uploads MIME/ext-whitelisted; SSRF all hardcoded (reCAPTCHA/smm/usage) |
| modula-best-grid-gallery | 3.0.22 | PLUGIN_INSTALL×4, RCE, MCP OPTIONS_WRITE, header-inj | CLEAN — install/activate gated by `install_plugins`/`activate_plugins` + slug whitelist; OAuth/MCP by design (PKCE-S256 + manage_options consent, token = bounded agent); `call_user_func` hardcoded builder. SUSPECT(low): `wp_core_gallery_import`/`ajax_import_images` nonce-only, but nonce only on manage_options page |
| molongui-authorship | 5.3.2 | SQLi, deserialize, XSS×6 | CLEAN — SQLi in `clone_post()` = dead code (0 callers) + `sanitize_key`; deserialize of own DB options (manage_options); bio stored XSS needs `unfiltered_html`. SUSPECT(low): `quick_add_author`/`handle_add_new_author` guest branch skips `create_users`, nonce-only — but nonce on `edit_others_posts` screen; stored text-sanitized + `esc_html` → spam only |
| strong-testimonials | 3.3.23 | PLUGIN_INSTALL, POI×3, BAC×6 | CLEAN — wpchill `activate-plugin` = `manage_options`; public form upload `upload_mimes`→jpg/gif/png + `wp_handle_upload`; POI all internal views table; stored XSS `wp_kses`. Minor: uninstall/view-add nonce-only but admin-screen nonce |
| wp-product-feed-manager | 2.25.0 (disk @since 3.25.0) | LFI, path-traversal, POI×6, header-inj | CLEAN — ~40 AJAX all nonce+`edit_feeds`/`manage_options`+is_admin (Editor+); 1 nopriv = one-shot transient-nonce loopback; LFI/traversal use `basename`+`realpath`; POI on WC `_product_attributes` (product-write priv). Scanner line numbers stale vs hardened disk build |
| simple-job-board | 2.14.6 | unauth resume upload, BAC | CLEAN — unauth upload gated by `wp_check_filetype` + forced on-disk extension + ext-allowlist (pdf/doc/...); resumes in `uploads/jobpost/` hardened by per-dir index.php + `.htaccess` force-download; download = `download_resume` cap; BAC writes caller's own user_meta |
| responsive-lightbox | 2.7.13 | gallery XSS, SSRF, CONTENT_DELETE, upload | CLEAN — remediated build; delete = nonce + `delete_terms`/`upload_files` + term-membership; SSRF hardcoded dfactory + host-allowlist; gallery nopriv handler int-casts ids + nonce; upload triple MIME-match + `upload_files` |
| wp-simple-firewall | 22.5.2 | POI | CLEAN — single ActionRouter boundary (fail-closed ExternalAccess + verifyProof + checkAccess); MFA email auto-login gated by 256-bit CSPRNG nonce hashed+bound to user ID, created only post-password + OTP; POI hint is `get_transient` (FP), real unserialize on plugin-owned options |
| rearrange-woocommerce-products | 6.2.0 | BAC (15 NO-GUARD), XSS×11 | CLEAN — "15 NO-GUARD" = scanner artifact (registration lines); all 8 free handlers nonce + admin/shop_manager/manage_woocommerce; frontend sort SQL all `absint`; XSS reflects `REQUEST_URI` via `esc_attr` / compares `$_GET['page']` only |
| custom-php-settings | 2.4.2 | XSS | CLEAN — .htaccess php_value write = admin + `check_admin_referer` (by design, not a finding); POI `unserialize` is dead code (0 callers); server-vars XSS = `esc_html` (FP) |

## 5-class + BAC coverage (sign-off)
- **SSRF:** reviewed (zero-bs-crm ×3, responsive-lightbox, wp-simple-firewall sync, wp-product-feed-manager loopback, job-board) — all hardcoded / host-allowlist-validated / self-targeted
- **XSS:** reviewed (molongui bio, modula field-builder, strong-testimonials form, rearrange REQUEST_URI, custom-php server-vars) — `unfiltered_html`-only / `esc_*` / `wp_kses` / non-reflected
- **SQLi:** reviewed (zero-bs-crm sort, molongui dead-code, rearrange frontend sort, wp-product-feed-manager, strong-testimonials) — `prepare`/`absint`/regex-validated, no tainted concatenation
- **RCE / file upload:** reviewed (job-board resume, strong-testimonials form, zero-bs-crm, modula upload-controller, custom-php-settings) — MIME/ext-gated / by-design-admin
- **POI:** reviewed (wp-simple-firewall, molongui, strong-testimonials, wp-product-feed-manager, custom-php dead code) — plugin-owned DB data / `allowed_classes=>false` / unreachable
- **BAC / missing-auth:** reviewed (zero-bs-crm portal, modula import, molongui guest-author, rearrange, job-board) — ownership-checked or nonce-as-capability (admin-screen nonces); low residuals noted below

## Residuals (all low / WPScan-class, nonce-as-capability — none confirmable)
1. **molongui-authorship** `quick_add_author`/`handle_add_new_author` guest branch — skips `create_users` cap, nonce-only; nonce rendered only on `edit_others_posts` screens → not low-priv reachable; stored fields text-sanitized + `esc_html` (spam-level).
2. **modula** `wp_core_gallery_import`/`ajax_import_images` — nonce-only, no cap; nonce only on `manage_options` page.
3. **strong-testimonials** `st_uninstall_plugin`/`view_add_form` — nonce-only; admin-screen nonce.
Each is defense-in-depth fragility, not an exploitable boundary crossing as shipped. If a future version exposes any of these nonces to a lower role, they become genuine (but low-severity) missing-authorization.

## Next
Clean VDP round — no PoC, no venue submission, no CVE 실사 (nothing confirmed). Lab untouched (no engine3 this round; the formlayer dynamic check from the prior round is already recorded there).

# Manual Triage — Bulk Round 2026-07-18 (30 low-exposure plugins)

- Target selection: `pick_targets.py --min 100` → 30 unscanned plugins, 200–300 active installs (low-scrutiny band, VDP-eligible install count).
- Scan: `bulk_scan.py` (engine1 taint + engine2 semgrep + engine4 authz). **128 candidates / 31 x-verified FP** written to KB.
- This doc records the **top-down human verification of every candidate**. Net result: **0 VDP-submittable vulnerabilities.** 102 candidates re-classified as manual false positives in `failed.json` (with reasons, so future scans don't re-surface them).

## Verdict per top plugin (by candidate count)

| Plugin | Ver | Cands | Manual verdict |
|---|---|---|---|
| v-form (VPSUForm) | 3.2.33 | 34 | XSS/SSRF/analytics-XSS = FP; **analytics SQLi (start_date/end_date) = REAL but `manage_options`-gated** → not VDP-acceptable |
| content-restrictor-for-divi | 2.0.0 | 32 | All in bundled **Freemius SDK** (`freemius/`) — vendor noise, admin-only, trusted API data → FP |
| dokan-kits | 3.1.7 | 32 | 31 = Freemius SDK vendor noise → FP |
| phone-directory | 7.1.2 | 7 | 6 SSRF = hardcoded API hosts (OpenAI/Gemini/OpenRouter) + nonce+cap guarded → FP; 1 = CMB2 vendor |
| easy-optimizer | 2.5.3 | 6 | advanced-cache.php LFI/XSS = robust path sanitization (no traversal, forced `index*.html[_gzip]`, `file_exists` gate) → FP; header-inj = host sanitized → FP |
| activity-log-pro | 1.0.9 | 4 | SSRF = hardcoded `ipinfo.io` host; deserialize = admin-read of self-written log meta (left as low-conf candidate) |
| bulk-edit-upsells (woo) | 4.1.1 | 2 | authz = any-logged-in-user marks a "sale notice" read (trivial); XSS = json-encoded token |
| apocalypse-meow | 23.1.0 | 2 | ajax.php SQLi = every field sanitized by-reference (`sanitize::ip/date`, `esc_sql`, whitelists for type/orderby/order) → FP |
| bp-restrict | 1.5.4 | 2 | Bundled **Redux Framework** extensions → vendor noise → FP |
| clipcloud-image-generation | 1.4.5 | 2 | SSRF = constant endpoints via `build_url(self::EP_*)` → FP |
| gs-woocommerce-products-slider | 3.0.5 | 2 | DELETE…IN($ids) = `array_map('absint',$ids)` + `check_admin_referer`+`manage_options` → FP |
| ithemeland-bulk-posts-editing-lite | 5.1.0 | 1 | authz "unauth-ajax" = **dead code**: registrar method never called + handler never defined → FP |
| qode-compare / watermark / admin-optimizer / others | — | 1 ea | qode SSRF = hardcoded URL (FP); watermark upload = `.ttf`-only + nonce + admin-only nonce exposure (low); admin-optimizer LFI = `$_FILES[…][tmp_name]` not a user path (FP) |

## The one genuine code defect (not VDP-worthy)

**v-form (VPSUForm) 3.2.33 — SQL injection in the analytics dashboard.**
`inc/admin/show-analytics-dashboard.php` builds `$start`/`$end` from raw `$_GET['start_date']`/`$_GET['end_date']` (only `$range` is `sanitize_text_field`'d) and interpolates them into `$wpdb->get_var/get_results("… BETWEEN '$start' AND '$end'")` with no `prepare()`.

- **Reachability:** included from `entries.php` (`entries_options_func`), registered `add_submenu_page(..., 'manage_options', 'vform_entries', ...)`. The file-top input filter only screens `select`/`frm_action`, **not** the date params — so the injection is reachable, but only by a user who already has `manage_options`.
- **Why not reportable:** administrator-privilege-gated SQLi on single-site is out of scope for Patchstack/WPScan (admins are trusted). No CSRF exfil path (blind, output not returned to a third party).

## CVE due-diligence (user-requested)

Checked existing advisories for VPSUForm/`v-form`:
- **CVE-2025-68551** — Sensitive Data Exposure, ≤ 3.2.24, Contributor-level, patched in **3.2.25** (Patchstack). The plugin is actively covered by a CNA and already past that patch (we scanned 3.2.33).
- No new CVE/VDP action taken: our only real finding is admin-gated and thus not independently reportable.

Sources: Patchstack VPSUForm entry; Managed-WP CVE-2025-68551 writeup.

## KB impact

- 102 candidates → `failed.json` as `manual_false_positive` with concrete reasons (Freemius/CMB2/Redux vendor code, hardcoded-host "SSRF", by-reference sanitizers, `absint`/`prepare`, path-sanitized cache drop-in, dead registrations, `$_FILES tmp_name`).
- KB after round: findings 1688 / confirmed 5 / candidates 1620 / false_positives 919.

## Lessons for the engines (recurring FP classes this round)

1. **Vendored SDKs** (`freemius/`, `inc/cmb/`, Redux `options/inc/extensions/`) dominate semgrep-only hits — should be path-excluded from plugin scans.
2. **"SSRF" on `wp_remote_*` with a constant/hardcoded host** (only query/path params user-influenced) is a false class — require the *host* to be taint-derived.
3. **By-reference sanitizers** (`sanitize::ip($x)` mutating in place) and **whitelist gates** (`in_array`, `array_key_exists`) defeat semgrep taint — worth modeling.
4. **File-level input guards** (an early `preg_match(...)→wp_die()`) neutralize downstream echoes the file-local pass flags.

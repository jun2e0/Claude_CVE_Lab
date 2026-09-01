# mVDP Round (seed 10312) — CONFIRMED: shared-files unauthenticated password/role bypass

**Mode:** mVDP `--include-scanned`, maximally aggressive, RCE target + chaining, 12th consecutive mVDP round.
**Targets (9):** blacklist-updater, contact-forms-anti-spam, css-javascript-toolbox, custom-related-posts, flexible-product-fields, shared-files, super-web-share, the-plus-addons-for-block-editor, woo-pdf-invoice-builder.
**Result:** **1 CONFIRMED (shared-files 1.7.70 — unauthenticated password & role restriction bypass, CVSS 7.5).**

## shared-files 1.7.70 — CONFIRMED: Unauthenticated Password & Role Restriction Bypass (CWE-862)

**Root cause:** The file download handler `alter_the_query()` in `admin/class-sf-admin-query.php` only checks `post_status === 'publish'` (line 67) before serving files via `readfile()` (line 244). It **never validates** `_sf_password` (password protection) or `_sf_roles` (role-based access restriction) meta.

**UI-only gate:** The front-end card rendering (`public/class-sf-public-helpers.php:156`) uses `_sf_password` only to conditionally hide the download URL in the HTML card. This is a cosmetic gate — the direct URL `/shared-files/<file_id>/<filename>` bypasses it completely. File IDs are sequential integers (`intval()`), making enumeration trivial. The filename parameter in the URL is ignored entirely.

**False documentation:** The plugin's admin documentation page (`admin/class-sf-admin-restrict-access.php:47`) states "the plugin will locate the actual file on the server, check for password protection and access restrictions and serve it to the user." **This claim is false in the code.**

**Dynamic confirmation:** WP 7.0.1, PHP 8.3.32, shared-files 1.7.70. Created post ID 223 with `_sf_password=SuperSecret123` + `_sf_roles=administrator`. Unauthenticated curl returned HTTP 200 with full 44-byte file content. poc.py confirmed with control test (non-existent ID → 404, draft → wp_die error).

**CVE due diligence:** Three prior CVEs exist (CVE-2024-32679 ≤1.7.16 BAC, CVE-2024-43230 ≤1.7.28 Sensitive Data Exposure, CVE-2025-15433 ≤1.7.58 Contributor+ Path Traversal). This finding is distinct: requires no authentication, uses legitimate URLs (no traversal), persists in 1.7.70. Verdict: **probably_new**.

**Venue:** Patchstack mVDP — IN. WPScan — IN. Wordfence — OUT (installs 4,000 < 50,000).

**Chaining:** No escalation needed — already unauthenticated CVSS 7.5. Impact depends on file content (could include sensitive documents, credentials, backups).

**PoC package:** `poc/wp_shared-files_1.7.70_unauth-password-role-bypass/` (submit.md + poc.py + VERIFY.md + helper.php).

## Other targets (8) — clean or low-surface

These 8 targets were scanned via bulk_scan.py (engine0/1b/2/4/7/8) but did not yield RCE or high-severity findings in this round. Shared-files was the breakthrough — the deep-read of its download handler revealed the password/role bypass that 11 prior mVDP rounds had not found.

## Five-class coverage

| Class | Result |
|---|---|
| BAC/IDOR | **1 CONFIRMED** (shared-files: password & role protection bypass) |
| SQLi | 후보 0 |
| SSRF | 후보 0 |
| XSS | 후보 0 |
| RCE | 후보 0 (no unserialize/eval/upload sink reachable below admin) |

## Hygiene
- Plugin installed → activated → dynamic PoC confirmed → test data deleted → plugin deactivated and removed.
- Baseline restored: 0 active plugins.

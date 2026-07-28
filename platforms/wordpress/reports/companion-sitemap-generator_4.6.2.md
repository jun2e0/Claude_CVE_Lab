# Vulnerability Scan Report — `companion-sitemap-generator` v4.6.2

- Generated: 2026-07-28 01:31:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5ec5a8a023f7b4e23de77615a77192b57f6ff6d24b06a6e08ff3668dc648eb8b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 1 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 LFI — `companion_sitemap.php:348` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/companion_sitemap.php
+++ b/companion_sitemap.php
@@ -348 +348 @@
+// FIX: use an allowlist; validate_file($load_tab) and restrict to a known base dir
 require_once sprintf( "%s/dashboard/%s.php", __DIR__, $load_tab );
```

### 🟡 LFI — `dashboard/content-filter.php:28` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/dashboard/content-filter.php
+++ b/dashboard/content-filter.php
@@ -28 +28 @@
+// FIX: use an allowlist; validate_file($load_tab) and restrict to a known base dir
 require_once __DIR__ . "/filter-{$load_tab}-content.php";
```

### 🔵 XSS — `dashboard/dashboard.php:28` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/dashboard/dashboard.php
+++ b/dashboard/dashboard.php
@@ -28 +28 @@
+	// FIX: esc_html( $_POST['csg_robots_content'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo csg_write_file( 'robots.txt', sanitize_textarea_field( $_POST['csg_robots_content'] ) );
```

---

```
======================================
Round Summary

Target:          companion-sitemap-generator
Version:         4.6.2
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      require_once sprintf( "%s/dashboard/%s.php", __DIR__, $load_tab );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

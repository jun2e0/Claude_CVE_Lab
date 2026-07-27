# Vulnerability Scan Report — `easy-affiliate-links` v3.9.0

- Generated: 2026-07-27 02:42:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d644ff351868d1d664b944a65b74b917a0e6e554732b7366092409f14178869e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `templates/admin/menu/import-export/export-csv.php:16` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/templates/admin/menu/import-export/export-csv.php
+++ b/templates/admin/menu/import-export/export-csv.php
@@ -16 +16 @@
+// FIX: esc_html( $export_links )   /* or esc_attr / wp_kses_post depending on context */
 echo $export_links;
```

### 🟠 XSS — `templates/admin/menu/import-export/export-xml.php:16` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/templates/admin/menu/import-export/export-xml.php
+++ b/templates/admin/menu/import-export/export-xml.php
@@ -16 +16 @@
+// FIX: esc_html( $export_links )   /* or esc_attr / wp_kses_post depending on context */
 echo $export_links;
```

### 🔵 LFI — `includes/admin/import-export/class-eafl-ie-import-csv.php:59` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/import-export/class-eafl-ie-import-csv.php
+++ b/includes/admin/import-export/class-eafl-ie-import-csv.php
@@ -59 +59 @@
+					// FIX: use an allowlist; validate_file($csv_content) and restrict to a known base dir
 					$csv_content = file_get_contents( $_FILES['csv']['tmp_name'] );
```

---

```
======================================
Round Summary

Target:          easy-affiliate-links
Version:         3.9.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      echo $export_links;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

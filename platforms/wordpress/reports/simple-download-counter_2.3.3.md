# Vulnerability Scan Report — `simple-download-counter` v2.3.3

- Generated: 2026-08-13 02:01:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fa18fa9f32deb346fd318ff2e7436b194296a5d854409d5647f8aaa7ab7610b4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `inc/functions-core.php:375` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/functions-core.php
+++ b/inc/functions-core.php
@@ -375 +375 @@
+// FIX: use an allowlist; validate_file($file_path) and restrict to a known base dir
 readfile($file_path);
```

### 🟡 LFI — `inc/functions-core.php:432` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/functions-core.php
+++ b/inc/functions-core.php
@@ -432 +432 @@
+// FIX: use an allowlist; validate_file($file_path) and restrict to a known base dir
 readfile($file_path);
```

## Cross-verified false positives

### ⚫ XSS — `inc/functions-admin.php:343` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/functions-admin.php
+++ b/inc/functions-admin.php
@@ -343 +343 @@
+		// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 		<input id="sdc_download_url" name="sdc_download_url" type="text" class="regular-text" size="40" value="<?php echo esc_url($url); ?>" placeholder="<?php echo esc_attr_e('Download URL', 'simple-download-counter'); ?>">
```

---

```
======================================
Round Summary

Target:          simple-download-counter
Version:         2.3.3
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      readfile($file_path);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

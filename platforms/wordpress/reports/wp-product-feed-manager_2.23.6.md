# Vulnerability Scan Report — `wp-product-feed-manager` v2.23.6

- Generated: 2026-07-22 08:17:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3228dd93d1b9b49351527963ddb4222b14f026503b3271760dcd98830554abec`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 LFI — `includes/data/wppfm-admin-functions.php:317` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file_path/$new_line)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/data/wppfm-admin-functions.php
+++ b/includes/data/wppfm-admin-functions.php
@@ -317 +317 @@
+// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 $handle = @fopen( $real_path, 'a' );
```

### 🟢 PATH_TRAVERSAL — `includes/data/wppfm-admin-functions.php:348` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file_path/$new_line)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/includes/data/wppfm-admin-functions.php
+++ b/includes/data/wppfm-admin-functions.php
@@ -348 +348 @@
+// FIX: sanitize_file_name( basename( $bytes_written ) ) + base-dir containment check
 $bytes_written = @fwrite( $handle, $line_to_write );
```

## Cross-verified false positives

### ⚫ XSS — `includes/data/class-wppfm-ajax-file.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/data/class-wppfm-ajax-file.php
+++ b/includes/data/class-wppfm-ajax-file.php
@@ -70 +70 @@
+// FIX: esc_html( $categories )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $categories );
```

---

```
======================================
Round Summary

Target:          wp-product-feed-manager
Version:         2.23.6
Finding:         lfi via fopen
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      $handle = @fopen( $real_path, 'a' );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

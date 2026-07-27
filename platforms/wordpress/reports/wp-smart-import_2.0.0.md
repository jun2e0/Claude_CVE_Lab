# Vulnerability Scan Report — `wp-smart-import` v2.0.0

- Generated: 2026-07-27 00:51:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c762d772d3341ea4a8a7e48ef943cb50dcc31429058da8cfa3b20c2f0f47e11d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 LFI — `includes/upload.php:124` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/upload.php
+++ b/includes/upload.php
@@ -124 +124 @@
+// FIX: use an allowlist; validate_file($response["type"]) and restrict to a known base dir
 $response["type"] = $f_data['extension']; // Assuming you want to include the file extension
```

### ⚪ PATH_TRAVERSAL — `includes/upload.php:218` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/upload.php
+++ b/includes/upload.php
@@ -218 +218 @@
-		    if (fwrite($fp, $data, strlen($data)) == false){ // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite 
+		    // FIX: sanitize_file_name( basename( $fp ) ) + base-dir containment check
+		    if (fwrite($fp, $data, strlen($data)) == false){ // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
```

## Cross-verified false positives

### ⚫ XSS — `views/admin/default.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/default.php
+++ b/views/admin/default.php
@@ -60 +60 @@
+					// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo wpSmartImportView::load( esc_attr( sanitize_text_field( wp_unslash( $_GET['page'] ) ) ), $action );
```

---

```
======================================
Round Summary

Target:          wp-smart-import
Version:         2.0.0
Finding:         lfi via include/require
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      $response["type"] = $f_data['extension']; // Assuming you want to include the fi
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

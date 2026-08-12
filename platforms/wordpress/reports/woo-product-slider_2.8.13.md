# Vulnerability Scan Report — `woo-product-slider` v2.8.13

- Generated: 2026-08-12 02:43:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `51fecf30ff26ab5abfda9752ee593028f907ac787d47dadd00ac8f1547c9271d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### ⚪ RCE — `src/Admin/views/models/classes/metabox.class.php:581` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/views/models/classes/metabox.class.php
+++ b/src/Admin/views/models/classes/metabox.class.php
@@ -581 +581 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data[ $field_id ] ) + allowlist
 					$data[ $field_id ] = call_user_func( $field['sanitize'], $field_value );
```

## Cross-verified false positives

### ⚫ XSS — `src/Includes/Import_Export.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Includes/Import_Export.php
+++ b/src/Includes/Import_Export.php
@@ -101 +101 @@
+// FIX: esc_html( $export )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($export, JSON_PRETTY_PRINT);
```

---

```
======================================
Round Summary

Target:          woo-product-slider
Version:         2.8.13
Finding:         rce via call_user_func
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      $data[ $field_id ] = call_user_func( $field['sanitize'], $field_value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

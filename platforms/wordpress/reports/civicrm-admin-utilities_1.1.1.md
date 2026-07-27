# Vulnerability Scan Report — `civicrm-admin-utilities` v1.1.1

- Generated: 2026-07-27 13:16:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f460978993c160b66b7ffe6aa4b42243151d28f1b2a1cfe6f0f5f87c2b82c3df`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `assets/templates/site-users-table.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/assets/templates/site-users-table.php
+++ b/assets/templates/site-users-table.php
@@ -44 +44 @@
+		// FIX: esc_html( $message_class )   /* or esc_attr / wp_kses_post depending on context */
 		<div class="<?php echo esc_attr( $message_class ); ?> notice is-dismissible">
```

---

```
======================================
Round Summary

Target:          civicrm-admin-utilities
Version:         1.1.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```

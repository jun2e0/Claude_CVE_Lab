# Vulnerability Scan Report — `ios-images-fixer` v1.3.0

- Generated: 2026-08-10 11:28:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `411d41c291127aadc7c50cdc38a6d1fd3309d515390b6daefcb4abeac6fd4072`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `ios-fixer-page.php:103` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ios-fixer-page.php
+++ b/ios-fixer-page.php
@@ -103 +103 @@
+    // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ); ?>" />
```

---

```
======================================
Round Summary

Target:          ios-images-fixer
Version:         1.3.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```

# Vulnerability Scan Report — `ithemeland-woo-bulk-orders-editing-lite` v3.1.0

- Generated: 2026-07-18 07:11:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `990c6d488698124551d221f64062133a6c793521b7578a724540895f3818c044`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 FILE_UPLOAD — `classes/controllers/WOBEL_Post.php:386` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/controllers/WOBEL_Post.php
+++ b/classes/controllers/WOBEL_Post.php
@@ -386 +386 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             $move_file = wp_handle_upload($_FILES['import_file'], $upload_overrides); //phpcs:ignore
```

## Cross-verified false positives

### ⚫ XSS — `classes/controllers/WOBEL_Ajax.php:1577` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/controllers/WOBEL_Ajax.php
+++ b/classes/controllers/WOBEL_Ajax.php
@@ -1577 +1577 @@
+        // FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
         echo (is_array($data)) ? wp_json_encode($data) : wp_kses($data, Sanitizer::allowed_html());
```

---

```
======================================
Round Summary

Target:          ithemeland-woo-bulk-orders-editing-lite
Version:         3.1.0
Finding:         file_upload via wp_handle_upload
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      $move_file = wp_handle_upload($_FILES['import_file'], $upload_overrides); //phpc
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```

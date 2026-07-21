# Vulnerability Scan Report — `ithemeland-bulk-posts-editing-lite` v5.1.0

- Generated: 2026-07-18 03:45:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1300728d571c1b38f73cec1374592b7c8b102bb0663503d0179a8807e4570083`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `classes/repositories/meta_field/Meta_Field_Main.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:get_meta_fields_json`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'get_meta_fields_json' -> handle_get_meta_fields_json() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `classes/controllers/WPBEL_Ajax.php:1406` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/controllers/WPBEL_Ajax.php
+++ b/classes/controllers/WPBEL_Ajax.php
@@ -1406 +1406 @@
+        // FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
         echo (is_array($data)) ? wp_json_encode($data) : wp_kses($data, Sanitizer::allowed_html());
```

### ⚫ XSS — `views/bulk_edit/post_types.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/bulk_edit/post_types.php
+++ b/views/bulk_edit/post_types.php
@@ -12 +12 @@
+        // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="item_id" value="<?php echo (!empty($_GET['id'])) ? intval($_GET['id']) : 0; //phpcs:ignore ?>">
```

---

```
======================================
Round Summary

Target:          ithemeland-bulk-posts-editing-lite
Version:         5.1.0
Finding:         broken_access_control via unauth-ajax:get_meta_fields_json
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      get_meta_fields_json -> handle_get_meta_fields_json()
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```

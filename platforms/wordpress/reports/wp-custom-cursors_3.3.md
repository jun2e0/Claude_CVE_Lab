# Vulnerability Scan Report — `wp-custom-cursors` v3.3

- Generated: 2026-08-19 12:00:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `68199bd77989347c8b27d0381e0e9f790270150cde0a7d103c693a2c36efe040`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ XSS — `admin/partials/wp-custom-cursors-add-new.php:481` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/wp-custom-cursors-add-new.php
+++ b/admin/partials/wp-custom-cursors-add-new.php
@@ -481 +481 @@
+											// FIX: esc_html( $_GET['edit_row'] )   /* or esc_attr / wp_kses_post depending on context */
 											<input type="hidden" name="update_id" value="<?php echo intval( esc_attr( sanitize_text_field( $_GET['edit_row'] ) ) ); ?>">
```

### ⚫ XSS — `admin/partials/wp-custom-cursors-cursor-maker.php:4050` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/wp-custom-cursors-cursor-maker.php
+++ b/admin/partials/wp-custom-cursors-cursor-maker.php
@@ -4050 +4050 @@
+                        // FIX: esc_html( $_GET['edit_row'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="hidden" name="update_id" value="<?php echo intval(esc_attr(sanitize_text_field($_GET['edit_row']))); ?>">
```

---

```
======================================
Round Summary

Target:          wp-custom-cursors
Version:         3.3
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```

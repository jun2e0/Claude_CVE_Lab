# Vulnerability Scan Report — `wp-customer-reviews` v3.8.1

- Generated: 2026-07-28 01:33:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1e1c364a7d1d6d8d6bab313dbd11e08614030f2c7b69334e8c08a4bec51b4ca8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ XSS — `include/admin/tools/delete-all-reviews.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/admin/tools/delete-all-reviews.php
+++ b/include/admin/tools/delete-all-reviews.php
@@ -18 +18 @@
+	// FIX: esc_html( $_POST['wpcr3_debug_code'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input name="wpcr3_debug_code" type="hidden" value="<?php echo esc_attr(sanitize_text_field(wp_unslash($_POST['wpcr3_debug_code'] ?? ''))); ?>" />
```

### ⚫ XSS — `include/admin/tools/reimport-2x.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/admin/tools/reimport-2x.php
+++ b/include/admin/tools/reimport-2x.php
@@ -19 +19 @@
+	// FIX: esc_html( $_POST['wpcr3_debug_code'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input name="wpcr3_debug_code" type="hidden" value="<?php echo esc_attr(sanitize_text_field(wp_unslash($_POST['wpcr3_debug_code'] ?? ''))); ?>" />
```

### ⚫ XSS — `include/admin/tools/remove-duplicates.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/admin/tools/remove-duplicates.php
+++ b/include/admin/tools/remove-duplicates.php
@@ -21 +21 @@
+	// FIX: esc_html( $_POST['wpcr3_debug_code'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input name="wpcr3_debug_code" type="hidden" value="<?php echo esc_attr(sanitize_text_field(wp_unslash($_POST['wpcr3_debug_code'] ?? ''))); ?>" />
```

---

```
======================================
Round Summary

Target:          wp-customer-reviews
Version:         3.8.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```

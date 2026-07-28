# Vulnerability Scan Report — `flexible-shipping` v6.10.0

- Generated: 2026-07-28 14:42:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bc31033f2c399698967c8a51a300e99ef0f28556d2d9c035185b5fc409c19b0c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### ⚪ XSS — `classes/table-rate/views/html-shipping-settings-info-description.php:22` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/table-rate/views/html-shipping-settings-info-description.php
+++ b/classes/table-rate/views/html-shipping-settings-info-description.php
@@ -22 +22 @@
+				// FIX: esc_html( $metabox )   /* or esc_attr / wp_kses_post depending on context */
 				<div class="content"><?php echo $metabox->get_body(); // phpcs:ignore ?></div>
```

## Cross-verified false positives

### ⚫ XSS — `classes/table-rate/views/html-shipping-method-settings.php:108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/table-rate/views/html-shipping-method-settings.php
+++ b/classes/table-rate/views/html-shipping-method-settings.php
@@ -108 +108 @@
+								       // FIX: esc_html( $_GET['instance_id'] )   /* or esc_attr / wp_kses_post depending on context */
 								       data-instance-id="<?php echo esc_attr( isset( $_GET['instance_id'] ) ? sanitize_key( $_GET['instance_id'] ) : '1' ); ?>"
```

### ⚫ XSS — `classes/table-rate/views/html-shipping-method-settings.php:164` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/table-rate/views/html-shipping-method-settings.php
+++ b/classes/table-rate/views/html-shipping-method-settings.php
@@ -164 +164 @@
+			// FIX: esc_html( $_GET['instance_id'] )   /* or esc_attr / wp_kses_post depending on context */
 			var empty_url = '<?php echo add_query_arg( 'methods_id', '', add_query_arg( 'action', 'delete', admin_url( 'admin.php?page=wc-settings&tab=shipping&instance_id=' . sanitize_key( $_GET['instance_id'] ) ) ) ); // phpcs:ignore ?>';
```

---

```
======================================
Round Summary

Target:          flexible-shipping
Version:         6.10.0
Finding:         xss via echo
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      <div class="content"><?php echo $metabox->get_body(); // phpcs:ignore ?></div>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

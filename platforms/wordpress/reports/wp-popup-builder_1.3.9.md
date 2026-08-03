# Vulnerability Scan Report — `wp-popup-builder` v1.3.9

- Generated: 2026-08-03 10:13:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cda0277d022f60384dcb74adae08d283982c41af9804e58cd81dca16dca766aa`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ XSS — `inc/popup.php:110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/popup.php
+++ b/inc/popup.php
@@ -110 +110 @@
+			// FIX: esc_html( $tabActiveOption )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="wppb_icon_button wppb-popup-tab <?php echo esc_attr($tabActiveOption); ?>" data-tab='option' data-tab-group="main-nav" href="#">
```

### ⚫ XSS — `inc/popup.php:154` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/popup.php
+++ b/inc/popup.php
@@ -154 +154 @@
+	// FIX: esc_html( $tabActiveOption )   /* or esc_attr / wp_kses_post depending on context */
 	<div class="wppb-popup-option wppb-popup-tab-container <?php echo esc_attr($tabActiveOption); ?>" data-tab-active='option' data-tab-group="main-nav">
```

---

```
======================================
Round Summary

Target:          wp-popup-builder
Version:         1.3.9
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```

# Vulnerability Scan Report — `custom-post-type-ui` v1.19.3

- Generated: 2026-07-17 02:49:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `14eec933dbf076367b758efec60fa3bf1aedf44956066bd6ea2defa6a248bd63`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 XSS — `classes/class.cptui_debug_info.php:67` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class.cptui_debug_info.php
+++ b/classes/class.cptui_debug_info.php
@@ -67 +67 @@
+// FIX: esc_html( $_SERVER['SERVER_SOFTWARE'] )   /* or esc_attr / wp_kses_post depending on context */
 Web Server Info:          <?php echo $_SERVER['SERVER_SOFTWARE'] . "\n"; // phpcs:ignore. ?>
```

## Cross-verified false positives

### ⚫ XSS — `inc/post-types.php:390` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/post-types.php
+++ b/inc/post-types.php
@@ -390 +390 @@
+						// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="hidden" name="cpt_type_status" id="cpt_type_status" value="<?php echo esc_attr( $tab ); ?>" />
```

### ⚫ XSS — `inc/taxonomies.php:442` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/taxonomies.php
+++ b/inc/taxonomies.php
@@ -442 +442 @@
+							// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="hidden" name="cpt_tax_status" id="cpt_tax_status" value="<?php echo esc_attr( $tab ); ?>" />
```

### ⚫ XSS — `inc/taxonomies.php:1409` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/taxonomies.php
+++ b/inc/taxonomies.php
@@ -1409 +1409 @@
+				// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="cpt_tax_status" id="cpt_tax_status" value="<?php echo esc_attr( $tab ); ?>" />
```

---

```
======================================
Round Summary

Target:          custom-post-type-ui
Version:         1.19.3
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 3
Root Cause:      Web Server Info:          <?php echo $_SERVER['SERVER_SOFTWARE'] . "\n"; // phpc
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```

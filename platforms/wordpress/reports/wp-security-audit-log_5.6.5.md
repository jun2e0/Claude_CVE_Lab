# Vulnerability Scan Report — `wp-security-audit-log` v5.6.5

- Generated: 2026-07-24 17:18:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `03fde46c64abdd73c95432c734515b0abeee8f7b48eab94aaa21c85a0d3fbe3f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 6 |

## Cross-verified false positives

### ⚫ XSS — `classes/ListAdminEvents/class-list-events.php:227` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/ListAdminEvents/class-list-events.php
+++ b/classes/ListAdminEvents/class-list-events.php
@@ -227 +227 @@
+				// FIX: esc_html( $_GET['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="orderby" value="' . \esc_attr( \sanitize_text_field( \wp_unslash( $_GET['orderby'] ) ) ) . '" />'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
```

### ⚫ XSS — `classes/ListAdminEvents/class-list-events.php:231` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/ListAdminEvents/class-list-events.php
+++ b/classes/ListAdminEvents/class-list-events.php
@@ -231 +231 @@
+				// FIX: esc_html( $_GET['order'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="order" value="' . \esc_attr( \sanitize_text_field( \wp_unslash( $_GET['order'] ) ) ) . '" />'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
```

### ⚫ XSS — `classes/ListAdminEvents/class-list-events.php:235` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/ListAdminEvents/class-list-events.php
+++ b/classes/ListAdminEvents/class-list-events.php
@@ -235 +235 @@
+				// FIX: esc_html( $_GET['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="post_mime_type" value="' . \esc_attr( \sanitize_text_field( \wp_unslash( $_GET['post_mime_type'] ) ) ) . '" />'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
```

### ⚫ XSS — `classes/ListAdminEvents/class-list-events.php:239` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/ListAdminEvents/class-list-events.php
+++ b/classes/ListAdminEvents/class-list-events.php
@@ -239 +239 @@
+				// FIX: esc_html( $_GET['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="detached" value="' . \esc_attr( \sanitize_text_field( \wp_unslash( $_GET['detached'] ) ) ) . '" />'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
```

### ⚫ XSS — `classes/Views/Settings.php:402` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/Views/Settings.php
+++ b/classes/Views/Settings.php
@@ -402 +402 @@
+			// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="page" value="<?php echo isset( $_GET['page'] ) ? esc_attr( \sanitize_text_field( wp_unslash( $_GET['page'] ) ) ) : false; ?>" />
```

### ⚫ XSS — `classes/Views/ToggleAlerts.php:236` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/Views/ToggleAlerts.php
+++ b/classes/Views/ToggleAlerts.php
@@ -236 +236 @@
+					// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="page" value="<?php echo isset( $_GET['page'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['page'] ) ) ) : false; ?>" />
```

---

```
======================================
Round Summary

Target:          wp-security-audit-log
Version:         5.6.5
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 6
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```

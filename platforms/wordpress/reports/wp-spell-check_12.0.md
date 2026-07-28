# Vulnerability Scan Report — `wp-spell-check` v12.0

- Generated: 2026-07-28 04:46:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ab2ff33777e9ecb775c402bcdd5d8e6496e11f1bfc1056f8dae4e77e5bdefa4e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 10 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/grammar/grammar_framework.php:729` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:finish_scan_gc`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wpgcx_finish_scan() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/class-html-results.php:465` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-html-results.php
+++ b/admin/class-html-results.php
@@ -465 +465 @@
+					// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="page" value="<?php echo esc_attr( isset( $_REQUEST['page'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['page'] ) ) : '' ); ?>" />
```

### ⚫ XSS — `admin/class-wpsc-dictionary.php:337` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpsc-dictionary.php
+++ b/admin/class-wpsc-dictionary.php
@@ -337 +337 @@
+			// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="page" value="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['page'] ) ) ); ?>" />
```

### ⚫ XSS — `admin/class-wpsc-ignore.php:407` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpsc-ignore.php
+++ b/admin/class-wpsc-ignore.php
@@ -407 +407 @@
+				// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="page" value="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['page'] ) ) ); ?>" />
```

### ⚫ XSS — `admin/class-wpsc-ignore.php:429` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpsc-ignore.php
+++ b/admin/class-wpsc-ignore.php
@@ -429 +429 @@
+				// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="page" value="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['page'] ) ) ); ?>" />
```

### ⚫ XSS — `admin/class-wpsc-options.php:903` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpsc-options.php
+++ b/admin/class-wpsc-options.php
@@ -903 +903 @@
+			// FIX: esc_html( $_POST['wpsc-scan-tab'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="wpsc-scan-tab" class="wpsc-nav-tab" value="<?php echo esc_attr( isset( $_POST['wpsc-scan-tab'] ) ? sanitize_text_field( wp_unslash( $_POST['wpsc-scan-tab'] ) ) : '' ); ?>">
```

### ⚫ XSS — `admin/class-wpsc-results.php:1373` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpsc-results.php
+++ b/admin/class-wpsc-results.php
@@ -1373 +1373 @@
+				// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="page" value="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['page'] ) ) ); ?>" />
```

### ⚫ XSS — `admin/class-wpsc-results.php:1617` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-wpsc-results.php
+++ b/admin/class-wpsc-results.php
@@ -1617 +1617 @@
+			// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="page" value="<?php echo esc_attr( wp_unslash( $_REQUEST['page'] ) ); ?>" />
```

### ⚫ XSS — `admin/grammar/class-grammar-results.php:549` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/grammar/class-grammar-results.php
+++ b/admin/grammar/class-grammar-results.php
@@ -549 +549 @@
+				// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="page" value="<?php echo esc_attr( isset( $_REQUEST['page'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['page'] ) ) : '' ); ?>" />
```

### ⚫ XSS — `admin/wpsc-empty-results.php:800` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/wpsc-empty-results.php
+++ b/admin/wpsc-empty-results.php
@@ -800 +800 @@
+						// FIX: esc_html( $ignore_message[0] )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<div class="wpsc-notice-success"><span class="wpsc-message">' . esc_html( $ignore_message[0] ) . '</span></div>';
```

### ⚫ XSS — `admin/wpsc-empty-results.php:816` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/wpsc-empty-results.php
+++ b/admin/wpsc-empty-results.php
@@ -816 +816 @@
+				// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="page" value="<?php echo esc_attr( wp_unslash( $_REQUEST['page'] ) ); ?>" />
```

---

```
======================================
Round Summary

Target:          wp-spell-check
Version:         12.0
Finding:         broken_access_control via authed-ajax:finish_scan_gc
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 10
Root Cause:      wp_ajax_finish_scan_gc -> wpgcx_finish_scan()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

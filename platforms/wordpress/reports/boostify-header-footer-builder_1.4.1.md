# Vulnerability Scan Report — `boostify-header-footer-builder` v1.4.1

- Generated: 2026-08-02 04:40:36Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `34cede5dc31f81550e7be0a62db39226ff351ac45f24b259f922760164d2d453`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 4 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟢 XSS — `inc/admin/class-metabox.php:260` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-metabox.php
+++ b/inc/admin/class-metabox.php
@@ -260 +260 @@
+// FIX: esc_html( $list_post )   /* or esc_attr / wp_kses_post depending on context */
 <div class="boostify-section-select-post <?php echo ( is_string( $list_post ) ? 'select-all' : 'render--post has-option' ); ?>">
```

### 🟢 XSS — `inc/admin/class-metabox.php:267` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-metabox.php
+++ b/inc/admin/class-metabox.php
@@ -267 +267 @@
+// FIX: esc_html( $list_post )   /* or esc_attr / wp_kses_post depending on context */
 <div class="boostify-section-render--post <?php echo ( is_string( $list_post ) ? 'hidden' : '' ); ?>">
```

### 🟢 XSS — `inc/admin/class-metabox.php:322` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-metabox.php
+++ b/inc/admin/class-metabox.php
@@ -322 +322 @@
+// FIX: esc_html( $list_ex_post )   /* or esc_attr / wp_kses_post depending on context */
 <div class="boostify-section-select-post <?php echo ( is_string( $list_ex_post ) ? 'select-all' : 'render--post has-option' ); ?>">
```

### 🟢 XSS — `inc/admin/class-metabox.php:329` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-metabox.php
+++ b/inc/admin/class-metabox.php
@@ -329 +329 @@
+// FIX: esc_html( $list_ex_post )   /* or esc_attr / wp_kses_post depending on context */
 <div class="boostify-section-render--post <?php echo ( is_string( $list_ex_post ) ? 'hidden' : '' ); ?>">
```

## Cross-verified false positives

### ⚫ XSS — `inc/admin/class-admin.php:146` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-admin.php
+++ b/inc/admin/class-admin.php
@@ -146 +146 @@
+				// FIX: esc_html( $display )   /* or esc_attr / wp_kses_post depending on context */
 				<span class="bhf-type"><?php echo esc_html( $display ); ?></span>
```

### ⚫ XSS — `inc/admin/class-admin.php:227` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-admin.php
+++ b/inc/admin/class-admin.php
@@ -227 +227 @@
+															// FIX: esc_html( $post_type )   /* or esc_attr / wp_kses_post depending on context */
 															<option value="<?php echo esc_attr( $post_type ); ?>">
```

### ⚫ XSS — `inc/admin/class-admin.php:251` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-admin.php
+++ b/inc/admin/class-admin.php
@@ -251 +251 @@
+															// FIX: esc_html( $post_type )   /* or esc_attr / wp_kses_post depending on context */
 															<option value="<?php echo esc_attr( $post_type ); ?>">
```

### ⚫ XSS — `inc/admin/class-metabox.php:494` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-metabox.php
+++ b/inc/admin/class-metabox.php
@@ -494 +494 @@
+				// FIX: esc_html( $length )   /* or esc_attr / wp_kses_post depending on context */
 				<select name="bhf_condition[<?php echo esc_html( $length ); ?>]" class="display-on">
```

---

```
======================================
Round Summary

Target:          boostify-header-footer-builder
Version:         1.4.1
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 4
Root Cause:      <div class="boostify-section-select-post <?php echo ( is_string( $list_post ) ? 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

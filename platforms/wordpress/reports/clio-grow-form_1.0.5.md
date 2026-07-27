# Vulnerability Scan Report — `clio-grow-form` v1.0.5

- Generated: 2026-07-27 02:42:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a504bc25cd7f312e43722adae69830b402dfb87ac517c036620cf3b2ccab145e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 7 |

## Cross-verified false positives

### ⚫ XSS — `includes/templates/form.php:3` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/templates/form.php
+++ b/includes/templates/form.php
@@ -3 +3 @@
+    // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
     <form method="post" action="<?php echo (isset($_SERVER['REQUEST_URI']) ? esc_url(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI']))) : ''); ?>">
```

### ⚫ XSS — `includes/templates/form.php:11` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/templates/form.php
+++ b/includes/templates/form.php
@@ -11 +11 @@
+            // FIX: esc_html( $nonce_verified )   /* or esc_attr / wp_kses_post depending on context */
             <input id="lf_first_name" name="lf_first_name" type="text" maxlength="255" value="<?php echo ($nonce_verified && isset($_POST['lf_first_name']) ? esc_attr(sanitize_text_field(wp_unslash($_POST['lf_first_name']))) : '' ); ?>" required='required' placeholder="<?php echo esc_attr(get_option('lf_firstname_placeholder_label')); ?>" />
```

### ⚫ XSS — `includes/templates/form.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/templates/form.php
+++ b/includes/templates/form.php
@@ -15 +15 @@
+            // FIX: esc_html( $_POST['lf_last_name'] )   /* or esc_attr / wp_kses_post depending on context */
             <input id="lf_last_name" name="lf_last_name" type="text" maxlength="255" value="<?php echo (isset($_POST['lf_last_name']) ? esc_attr(sanitize_text_field(wp_unslash($_POST['lf_last_name']))) : '' ); ?>" required='required' placeholder="<?php echo esc_attr(get_option('lf_lastname_placeholder_label')); ?>" />
```

### ⚫ XSS — `includes/templates/form.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/templates/form.php
+++ b/includes/templates/form.php
@@ -19 +19 @@
+            // FIX: esc_html( $_POST['lf_email'] )   /* or esc_attr / wp_kses_post depending on context */
             <input id="lf_email" name="lf_email" type="email" maxlength="255" value="<?php echo (isset($_POST['lf_email']) ? esc_attr(sanitize_email(wp_unslash($_POST['lf_email']))) : '' ); ?>" required='required' placeholder="<?php echo esc_attr(get_option('lf_email_placeholder_label')); ?>" />
```

### ⚫ XSS — `includes/templates/form.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/templates/form.php
+++ b/includes/templates/form.php
@@ -23 +23 @@
+            // FIX: esc_html( $_POST['lf_phone'] )   /* or esc_attr / wp_kses_post depending on context */
             <input id="lf_phone" name="lf_phone" type="text" maxlength="24" value="<?php echo (isset($_POST['lf_phone']) ? esc_attr(sanitize_text_field(wp_unslash($_POST['lf_phone']))) : '' ); ?>" placeholder="<?php echo esc_attr(get_option('lf_phone_placeholder_label')); ?>" />
```

### ⚫ XSS — `includes/templates/form.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/templates/form.php
+++ b/includes/templates/form.php
@@ -27 +27 @@
+			// FIX: esc_html( $_POST['lf_message'] )   /* or esc_attr / wp_kses_post depending on context */
 			<textarea id="lf_message" name="lf_message" required='required' placeholder="<?php echo esc_attr(get_option('lf_message_placeholder_label')) ?>"><?php echo (isset($_POST['lf_message']) ? esc_attr(sanitize_text_field(wp_unslash($_POST['lf_message']))) : '' ); ?></textarea>
```

### ⚫ XSS — `includes/templates/form.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/templates/form.php
+++ b/includes/templates/form.php
@@ -32 +32 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="checkbox" id="lf_disclaimer" name="lf_disclaimer_checkbox" <?php echo esc_attr($this->is_selected('i_agree', isset($_POST['lf_disclaimer_checkbox']) ? sanitize_text_field(wp_unslash($_POST['lf_disclaimer_checkbox'])) : '','checkbox')) ?> value="i_agree" required='true'/>
```

---

```
======================================
Round Summary

Target:          clio-grow-form
Version:         1.0.5
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 7
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```

# Vulnerability Scan Report — `super-testimonial` v5.0.1

- Generated: 2026-08-12 09:07:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `772b4d5eab62eeaf411797d22d8c93fe0604df1708e7eedfc2b8ff83d1914245`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🔵 FILE_UPLOAD — `includes/admin/frontend-form-shortcode.php:128` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin/frontend-form-shortcode.php
+++ b/includes/admin/frontend-form-shortcode.php
@@ -128 +128 @@
+                        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                         $upload = wp_handle_upload($file, array('test_form' => false));
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/tp-testimonials-admin.php:540` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tps_super_testimonials_plugin_review_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax tps_super_testimonials_plugin_review_dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/frontend-form-shortcode.php:149` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/frontend-form-shortcode.php
+++ b/includes/admin/frontend-form-shortcode.php
@@ -149 +149 @@
+                        // FIX: esc_html( $redirect_url )   /* or esc_attr / wp_kses_post depending on context */
                         echo '<script>window.location.href="' . esc_url($redirect_url) . '";</script>';
```

### ⚫ XSS — `includes/admin/frontend-form-shortcode.php:205` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/frontend-form-shortcode.php
+++ b/includes/admin/frontend-form-shortcode.php
@@ -205 +205 @@
+                            // FIX: esc_html( $field['type'] )   /* or esc_attr / wp_kses_post depending on context */
                             echo '<input type="' . esc_attr($field['type']) . '" id="' . esc_attr($unique_field_id) . '" name="' . esc_attr($key) . '" value="' . esc_attr($submitted_data[$key] ?? '') . '" ' . $placeholder_attr . ' ' . $required_attr . '>';
```

### ⚫ XSS — `includes/admin/frontend-form-shortcode.php:207` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/frontend-form-shortcode.php
+++ b/includes/admin/frontend-form-shortcode.php
@@ -207 +207 @@
+                            // FIX: esc_html( $unique_field_id )   /* or esc_attr / wp_kses_post depending on context */
                             echo '<textarea id="' . esc_attr($unique_field_id) . '" name="' . esc_attr($key) . '" ' . $placeholder_attr . ' ' . $required_attr . '>' . esc_textarea($submitted_data[$key] ?? '') . '</textarea>';
```

---

```
======================================
Round Summary

Target:          super-testimonial
Version:         5.0.1
Finding:         file_upload via wp_handle_upload
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 3
Root Cause:      $upload = wp_handle_upload($file, array('test_form' => false));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

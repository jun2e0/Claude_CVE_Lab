# Vulnerability Scan Report — `ecards-lite` v4.3.4

- Generated: 2026-09-17 13:33:52Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8c95a3a51951e341a655f5892c51345ec8f45fd003c9395715fc918943cabe93`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| ⚪ needs_review | 21 |

## Findings (candidates / confirmed)

### ⚪ OPTIONS_WRITE — `includes/page-options.php:12` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/page-options.php
+++ b/includes/page-options.php
@@ -12 +12 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'ecard_label', sanitize_text_field( $_POST['ecard_label'] ) );
```

### ⚪ OPTIONS_WRITE — `includes/page-options.php:14` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/page-options.php
+++ b/includes/page-options.php
@@ -14 +14 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'ecard_image_size', sanitize_text_field( $_POST['ecard_image_size'] ) );
```

### ⚪ OPTIONS_WRITE — `includes/page-options.php:15` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/page-options.php
+++ b/includes/page-options.php
@@ -15 +15 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'ecard_shortcode_fix', sanitize_text_field( $_POST['ecard_shortcode_fix'] ) );
```

### ⚪ OPTIONS_WRITE — `includes/page-options.php:16` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/page-options.php
+++ b/includes/page-options.php
@@ -16 +16 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'ecard_html_fix', sanitize_text_field( $_POST['ecard_html_fix'] ) );
```

### ⚪ OPTIONS_WRITE — `includes/page-options.php:18` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/page-options.php
+++ b/includes/page-options.php
@@ -18 +18 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'ecard_use_akismet', sanitize_text_field( $_POST['ecard_use_akismet'] ) );
```

### ⚪ OPTIONS_WRITE — `includes/page-options.php:24` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/page-options.php
+++ b/includes/page-options.php
@@ -24 +24 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'ecard_restrictions', sanitize_text_field( $_POST['ecard_restrictions'] ) );
```

### ⚪ OPTIONS_WRITE — `includes/page-options.php:25` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/page-options.php
+++ b/includes/page-options.php
@@ -25 +25 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'ecard_restrictions_message', sanitize_text_field( $_POST['ecard_restrictions_message'] ) );
```

### ⚪ OPTIONS_WRITE — `includes/page-options.php:31` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/page-options.php
+++ b/includes/page-options.php
@@ -31 +31 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'ecard_behaviour', sanitize_text_field( $_POST['ecard_behaviour'] ) );
```

### ⚪ OPTIONS_WRITE — `includes/page-options.php:32` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/page-options.php
+++ b/includes/page-options.php
@@ -32 +32 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'ecard_link_anchor', sanitize_text_field( $_POST['ecard_link_anchor'] ) );
```

### ⚪ OPTIONS_WRITE — `includes/page-options.php:34` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/page-options.php
+++ b/includes/page-options.php
@@ -34 +34 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'ecard_title', $_POST['ecard_title'] );
```

### ⚪ OPTIONS_WRITE — `includes/page-options.php:35` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/page-options.php
+++ b/includes/page-options.php
@@ -35 +35 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'ecard_body_additional', esc_html( $_POST['ecard_body_additional'] ) );
```

### ⚪ OPTIONS_WRITE — `includes/page-options.php:36` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/page-options.php
+++ b/includes/page-options.php
@@ -36 +36 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'ecard_body_footer', sanitize_text_field( $_POST['ecard_body_footer'] ) );
```

### ⚪ OPTIONS_WRITE — `includes/page-options.php:38` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/page-options.php
+++ b/includes/page-options.php
@@ -38 +38 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'ecard_body_toggle', sanitize_text_field( $_POST['ecard_body_toggle'] ) );
```

### ⚪ OPTIONS_WRITE — `includes/page-options.php:40` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/page-options.php
+++ b/includes/page-options.php
@@ -40 +40 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'ecard_send_behaviour', sanitize_text_field( $_POST['ecard_send_behaviour'] ) );
```

### ⚪ OPTIONS_WRITE — `includes/page-options.php:41` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/page-options.php
+++ b/includes/page-options.php
@@ -41 +41 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'ecard_hardcoded_email', sanitize_email( $_POST['ecard_hardcoded_email'] ) );
```

### ⚪ OPTIONS_WRITE — `includes/page-options.php:49` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/page-options.php
+++ b/includes/page-options.php
@@ -49 +49 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'ecard_label_name_own', wp_unslash( sanitize_text_field( $_POST['ecard_label_name_own'] ) ) );
```

### ⚪ OPTIONS_WRITE — `includes/page-options.php:50` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/page-options.php
+++ b/includes/page-options.php
@@ -50 +50 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'ecard_label_email_own', wp_unslash( sanitize_text_field( $_POST['ecard_label_email_own'] ) ) );
```

### ⚪ OPTIONS_WRITE — `includes/page-options.php:51` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/page-options.php
+++ b/includes/page-options.php
@@ -51 +51 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'ecard_label_email_friend', wp_unslash( sanitize_text_field( $_POST['ecard_label_email_friend'] ) ) );
```

### ⚪ OPTIONS_WRITE — `includes/page-options.php:52` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/page-options.php
+++ b/includes/page-options.php
@@ -52 +52 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'ecard_label_message', wp_unslash( sanitize_text_field( $_POST['ecard_label_message'] ) ) );
```

### ⚪ OPTIONS_WRITE — `includes/page-options.php:53` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/page-options.php
+++ b/includes/page-options.php
@@ -53 +53 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'ecard_label_success', sanitize_text_field( $_POST['ecard_label_success'] ) );
```

### ⚪ OPTIONS_WRITE — `includes/page-options.php:54` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/page-options.php
+++ b/includes/page-options.php
@@ -54 +54 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'ecard_submit', wp_unslash( sanitize_text_field( $_POST['ecard_submit'] ) ) );
```

### 🔶 XSS — `ecards-lite.php:211` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=ecard_label_success)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ecards-lite
Version:         4.3.4
Finding:         options_write via update_option
Status:          needs_review
Candidates:      22  FalsePositives(x-verified): 0
Root Cause:      update_option( 'ecard_label', sanitize_text_field( $_POST['ecard_label'] ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

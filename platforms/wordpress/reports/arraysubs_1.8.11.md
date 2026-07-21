# Vulnerability Scan Report — `arraysubs` v1.8.11

- Generated: 2026-07-17 17:21:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3299c4d3eedd2598254f16c9054267105d8adeca37398c0ae884a034eb91b79a`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 9 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🔵 RCE — `src/Features/SubscriptionProducts/Services/Hooks.php:600` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/Features/SubscriptionProducts/Services/Hooks.php
+++ b/src/Features/SubscriptionProducts/Services/Hooks.php
@@ -600 +600 @@
+                // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
                 $value = call_user_func($sanitize_callback, wp_unslash($_POST[$key][$loop]));
```

### ⚪ LFI — `src/Features/MembersAccess/REST/RestrictionController.php:542` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Features/MembersAccess/REST/RestrictionController.php
+++ b/src/Features/MembersAccess/REST/RestrictionController.php
@@ -542 +542 @@
+        // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
         $include = $request->get_param('include') ?? '';
```

### ⚪ LFI — `src/Features/MembersAccess/REST/RestrictionController.php:558` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Features/MembersAccess/REST/RestrictionController.php
+++ b/src/Features/MembersAccess/REST/RestrictionController.php
@@ -558 +558 @@
+        // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
         if (!empty($include)) {
```

### ⚪ LFI — `src/Features/MembersAccess/REST/RestrictionController.php:559` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Features/MembersAccess/REST/RestrictionController.php
+++ b/src/Features/MembersAccess/REST/RestrictionController.php
@@ -559 +559 @@
+            // FIX: use an allowlist; validate_file($ids) and restrict to a known base dir
             $ids = array_filter(array_map('absint', explode(',', $include)));
```

### ⚪ LFI — `src/Features/MembersAccess/REST/RestrictionController.php:609` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Features/MembersAccess/REST/RestrictionController.php
+++ b/src/Features/MembersAccess/REST/RestrictionController.php
@@ -609 +609 @@
+        // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
         $include = $request->get_param('include') ?? '';
```

### ⚪ LFI — `src/Features/MembersAccess/REST/RestrictionController.php:622` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Features/MembersAccess/REST/RestrictionController.php
+++ b/src/Features/MembersAccess/REST/RestrictionController.php
@@ -622 +622 @@
+        // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
         if (!empty($include)) {
```

### ⚪ LFI — `src/Features/MembersAccess/REST/RestrictionController.php:623` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Features/MembersAccess/REST/RestrictionController.php
+++ b/src/Features/MembersAccess/REST/RestrictionController.php
@@ -623 +623 @@
+            // FIX: use an allowlist; validate_file($ids) and restrict to a known base dir
             $ids = array_filter(array_map('absint', explode(',', $include)));
```

### ⚪ FILE_UPLOAD — `src/Features/ProfileFields/Services/AccountFields.php:406` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Features/ProfileFields/Services/AccountFields.php
+++ b/src/Features/ProfileFields/Services/AccountFields.php
@@ -406 +406 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         if (move_uploaded_file($file['tmp_name'], $dest)) {
```

### ⚪ FILE_UPLOAD — `src/Features/ProfileFields/Services/AdminFields.php:270` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Features/ProfileFields/Services/AdminFields.php
+++ b/src/Features/ProfileFields/Services/AdminFields.php
@@ -270 +270 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         if (move_uploaded_file($file['tmp_name'], $dest)) {
```

### ⚪ FILE_UPLOAD — `src/Features/ProfileFields/Services/AdminFields.php:332` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Features/ProfileFields/Services/AdminFields.php
+++ b/src/Features/ProfileFields/Services/AdminFields.php
@@ -332 +332 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         if (move_uploaded_file($file['tmp_name'], $dest)) {
```

## Cross-verified false positives

### ⚫ XSS — `src/Features/ProfileFields/Services/AccountFields.php:127` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Features/ProfileFields/Services/AccountFields.php
+++ b/src/Features/ProfileFields/Services/AccountFields.php
@@ -127 +127 @@
+                // FIX: esc_html( $field_name )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<input type="text" class="woocommerce-Input woocommerce-Input--text input-text" name="' . esc_attr($field_name) . '" id="' . esc_attr($field_id) . '" value="' . esc_attr($value) . '" placeholder="' . $placeholder . '"' . $req_attr . ' />';
```

### ⚫ XSS — `src/Features/ProfileFields/Services/AccountFields.php:131` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Features/ProfileFields/Services/AccountFields.php
+++ b/src/Features/ProfileFields/Services/AccountFields.php
@@ -131 +131 @@
+                // FIX: esc_html( $field_name )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<textarea class="woocommerce-Input woocommerce-Input--textarea input-text" name="' . esc_attr($field_name) . '" id="' . esc_attr($field_id) . '" rows="4" placeholder="' . $placeholder . '"' . $req_attr . '>' . esc_textarea($value) . '</textarea>';
```

### ⚫ XSS — `src/Features/ProfileFields/Services/AccountFields.php:147` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Features/ProfileFields/Services/AccountFields.php
+++ b/src/Features/ProfileFields/Services/AccountFields.php
@@ -147 +147 @@
+                // FIX: esc_html( $field_name )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<input type="date" class="woocommerce-Input woocommerce-Input--date input-text" name="' . esc_attr($field_name) . '" id="' . esc_attr($field_id) . '" value="' . esc_attr($value) . '"' . $req_attr . ' />';
```

### ⚫ XSS — `src/Features/ProfileFields/Services/AccountFields.php:195` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Features/ProfileFields/Services/AccountFields.php
+++ b/src/Features/ProfileFields/Services/AccountFields.php
@@ -195 +195 @@
+            // FIX: esc_html( $file_url )   /* or esc_attr / wp_kses_post depending on context */
             echo '<a href="' . esc_url($file_url) . '" target="_blank" rel="noopener noreferrer">' . esc_html(basename($value)) . '</a>';
```

### ⚫ XSS — `src/Features/ProfileFields/Services/AccountFields.php:198` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Features/ProfileFields/Services/AccountFields.php
+++ b/src/Features/ProfileFields/Services/AccountFields.php
@@ -198 +198 @@
+            // FIX: esc_html( $field_name )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="' . esc_attr($field_name) . '_existing" value="' . esc_attr($value) . '" />';
```

---

```
======================================
Round Summary

Target:          arraysubs
Version:         1.8.11
Finding:         rce via call_user_func
Status:          inconclusive_authgated
Candidates:      10  FalsePositives(x-verified): 5
Root Cause:      $value = call_user_func($sanitize_callback, wp_unslash($_POST[$key][$loop]));
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```

# Vulnerability Scan Report — `csv-importer-plus-for-acf` v1.5.0

- Generated: 2026-09-17 13:35:13Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d5c3ceed7cb92025cb1f6290a076e6a5450b2e80682bacf7547a221d11d88a4e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 6 |
| 🔵 inconclusive_authgated | 3 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `templates/advanced-settings.php:30` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/templates/advanced-settings.php
+++ b/templates/advanced-settings.php
@@ -30 +30 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       update_option('cipfa_flush_cache', $cipfa_flush_cache);
```

### 🔵 OPTIONS_WRITE — `templates/advanced-settings.php:34` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/templates/advanced-settings.php
+++ b/templates/advanced-settings.php
@@ -34 +34 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       update_option('cipfa_enable_log', $cipfa_enable_log);
```

### 🔵 FILE_UPLOAD — `templates/mapping-form.php:35` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/templates/mapping-form.php
+++ b/templates/mapping-form.php
@@ -35 +35 @@
+   // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
    $cipfa_movefile = wp_handle_upload($_FILES['csv_file'], $cipfa_upload_overrides);
```

### 🔶 FILE_UPLOAD — `includes/base/CIPFA_CsvImporter.php:33` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in cipfa_data_ajax (reach=AJAX-AUTH) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `templates/mapping-form.php:1` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in @file:templates\mapping-form.php (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/base/CIPFA_CsvImporter.php:137` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=cipfa_total_imported_so_far, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `templates/advanced-settings.php:30` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=cipfa_flush_cache, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `templates/advanced-settings.php:34` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=cipfa_enable_log, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `templates/mapping-form.php:40` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from FILES reaches a maybe_unserialize store (key=cipfa_csv_file_path, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `templates/mapping-form.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/mapping-form.php
+++ b/templates/mapping-form.php
@@ -44 +44 @@
+      // FIX: esc_html( $cipfa_movefile['error'] )   /* or esc_attr / wp_kses_post depending on context */
       echo '<div class="error"><p>' . sprintf(esc_html__('Error uploading file: %s', 'csv-importer-plus-for-acf'), esc_html($cipfa_movefile['error'])) . '</p></div>';
```

### ⚫ XSS — `templates/mapping-form.php:146` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/mapping-form.php
+++ b/templates/mapping-form.php
@@ -146 +146 @@
+         // FIX: esc_html( $cipfa_edit_existing )   /* or esc_attr / wp_kses_post depending on context */
          <input type="hidden" name="edit_existing" value="<?php echo esc_attr($cipfa_edit_existing); ?>" />
```

### ⚫ XSS — `templates/mapping-form.php:147` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/mapping-form.php
+++ b/templates/mapping-form.php
@@ -147 +147 @@
+         // FIX: esc_html( $cipfa_flush_cache )   /* or esc_attr / wp_kses_post depending on context */
          <input type="hidden" name="flush_cache" value="<?php echo esc_attr($cipfa_flush_cache); ?>" />
```

### ⚫ XSS — `templates/mapping-form.php:148` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/mapping-form.php
+++ b/templates/mapping-form.php
@@ -148 +148 @@
+         // FIX: esc_html( $cipfa_enable_log )   /* or esc_attr / wp_kses_post depending on context */
          <input type="hidden" name="enable_log" value="<?php echo esc_attr($cipfa_enable_log); ?>" />
```

---

```
======================================
Round Summary

Target:          csv-importer-plus-for-acf
Version:         1.5.0
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      9  FalsePositives(x-verified): 4
Root Cause:      update_option('cipfa_flush_cache', $cipfa_flush_cache);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

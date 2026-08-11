# Vulnerability Scan Report — `llms-full-txt-generator` v2.1.2

- Generated: 2026-08-11 09:03:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6f9042ed0f25e232489fe3a73a242b1524eb83ce3d6b8cfa7873d8cd3b62557a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 12 |

## Findings (candidates / confirmed)

### ⚪ PATH_TRAVERSAL — `includes/class-llms-generator.php:42` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-llms-generator.php
+++ b/includes/class-llms-generator.php
@@ -42 +42 @@
+                // FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
                 @unlink($path);
```

### ⚪ FILE_DELETE — `includes/class-llms-generator.php:42` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-llms-generator.php
+++ b/includes/class-llms-generator.php
@@ -42 +42 @@
+                // FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
                 @unlink($path);
```

### ⚪ OPTIONS_WRITE — `includes/class-llms-rest-api.php:150` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-llms-rest-api.php
+++ b/includes/class-llms-rest-api.php
@@ -150 +150 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('llms_full_txt_generator_files_to_generate', array_column($data['filesToGenerate'] ?? [], 'value'));
```

### ⚪ OPTIONS_WRITE — `includes/class-llms-rest-api.php:152` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-llms-rest-api.php
+++ b/includes/class-llms-rest-api.php
@@ -152 +152 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('llms_full_txt_generator_include_excerpt', !empty($data['includeExcerpt']));
```

### ⚪ OPTIONS_WRITE — `includes/class-llms-rest-api.php:153` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-llms-rest-api.php
+++ b/includes/class-llms-rest-api.php
@@ -153 +153 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('llms_full_txt_generator_include_urls', sanitize_textarea_field($data['includeUrls'] ?? ''));
```

### ⚪ OPTIONS_WRITE — `includes/class-llms-rest-api.php:154` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-llms-rest-api.php
+++ b/includes/class-llms-rest-api.php
@@ -154 +154 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('llms_full_txt_generator_exclude_urls', sanitize_textarea_field($data['excludeUrls'] ?? ''));
```

### ⚪ OPTIONS_WRITE — `includes/class-llms-rest-api.php:155` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-llms-rest-api.php
+++ b/includes/class-llms-rest-api.php
@@ -155 +155 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('llms_full_txt_generator_admin_email', sanitize_email($data['adminEmail'] ?? ''));
```

### ⚪ OPTIONS_WRITE — `includes/class-llms-rest-api.php:156` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-llms-rest-api.php
+++ b/includes/class-llms-rest-api.php
@@ -156 +156 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('llms_full_txt_generator_include_admin_email', !empty($data['includeAdminEmail']));
```

### ⚪ OPTIONS_WRITE — `includes/class-llms-rest-api.php:157` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-llms-rest-api.php
+++ b/includes/class-llms-rest-api.php
@@ -157 +157 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('llms_full_txt_generator_company_name', sanitize_text_field($data['companyName'] ?? ''));
```

### ⚪ OPTIONS_WRITE — `includes/class-llms-rest-api.php:158` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-llms-rest-api.php
+++ b/includes/class-llms-rest-api.php
@@ -158 +158 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('llms_full_txt_generator_company_description', sanitize_textarea_field($data['companyDescription'] ?? ''));
```

### ⚪ OPTIONS_WRITE — `includes/class-llms-rest-api.php:159` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-llms-rest-api.php
+++ b/includes/class-llms-rest-api.php
@@ -159 +159 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('llms_full_txt_generator_update_frequency', $data['updateFrequency'] ?? 'manual');
```

### ⚪ OPTIONS_WRITE — `includes/class-llms-rest-api.php:160` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-llms-rest-api.php
+++ b/includes/class-llms-rest-api.php
@@ -160 +160 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('llms_full_txt_generator_respect_seo', !empty($data['respectSeo']));
```

---

```
======================================
Round Summary

Target:          llms-full-txt-generator
Version:         2.1.2
Finding:         path_traversal via unlink
Status:          needs_review
Candidates:      12  FalsePositives(x-verified): 0
Root Cause:      @unlink($path);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

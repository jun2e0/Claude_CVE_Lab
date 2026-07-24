# Vulnerability Scan Report — `capability-manager-enhanced` v2.45.0

- Generated: 2026-07-24 13:31:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9806459a1506fa9ceab20e7f66eea051cf401770f79053c0be3b5b36f08ec9e3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 4 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 13 |

## Findings (candidates / confirmed)

### 🟢 XSS — `framework/lib/formating.php:57` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $message)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/framework/lib/formating.php
+++ b/framework/lib/formating.php
@@ -57 +57 @@
+// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div id="error" class="error"><p><strong>' . $message . '</strong></p></div>';
```

### 🔵 FILE_UPLOAD — `includes/backup-handler.php:156` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/backup-handler.php
+++ b/includes/backup-handler.php
@@ -156 +156 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             $file         = wp_handle_upload( $_FILES['import_file'], $overrides );
```

### 🔵 LFI — `includes/backup-handler.php:170` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/backup-handler.php
+++ b/includes/backup-handler.php
@@ -170 +170 @@
+            // FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
             $raw  = file_get_contents( $file['file'] );
```

### 🔵 XSS — `includes/features/editor-features.php:127` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/features/editor-features.php
+++ b/includes/features/editor-features.php
@@ -127 +127 @@
+                                    // FIX: esc_html( $_REQUEST['ppc-tab'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <li class="editor-features-tab gutenberg-tab nav-tab <?php if (empty($_REQUEST['ppc-tab']) || ('gutenberg' == $_REQUEST['ppc-tab'])) echo 'nav-tab-active';?>"
```

### 🔵 XSS — `includes/features/editor-features.php:130` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/features/editor-features.php
+++ b/includes/features/editor-features.php
@@ -130 +130 @@
+                                    // FIX: esc_html( $_REQUEST['ppc-tab'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <li class="editor-features-tab classic-tab nav-tab <?php if (!empty($_REQUEST['ppc-tab']) && ('classic' == $_REQUEST['ppc-tab'])) echo 'nav-tab-active';?>"
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin-notices/admin-notices.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ppc_admin_notice_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax adminNoticeAjaxHandler() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/features/admin-styles/admin-styles.php:405` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/features/admin-styles/admin-styles.php
+++ b/includes/features/admin-styles/admin-styles.php
@@ -405 +405 @@
+        // FIX: esc_html( $settings['admin_favicon'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<link rel="icon" href="' . esc_url($settings['admin_favicon']) . '" sizes="32x32" />' . "\n";
```

### ⚫ XSS — `includes/features/admin-styles/admin-styles.php:406` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/features/admin-styles/admin-styles.php
+++ b/includes/features/admin-styles/admin-styles.php
@@ -406 +406 @@
+        // FIX: esc_html( $settings['admin_favicon'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<link rel="icon" href="' . esc_url($settings['admin_favicon']) . '" sizes="192x192" />' . "\n";
```

### ⚫ XSS — `includes/features/admin-styles/admin-styles.php:407` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/features/admin-styles/admin-styles.php
+++ b/includes/features/admin-styles/admin-styles.php
@@ -407 +407 @@
+        // FIX: esc_html( $settings['admin_favicon'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<link rel="apple-touch-icon" href="' . esc_url($settings['admin_favicon']) . '" />' . "\n";
```

### ⚫ XSS — `includes/features/admin-styles/admin-styles.php:408` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/features/admin-styles/admin-styles.php
+++ b/includes/features/admin-styles/admin-styles.php
@@ -408 +408 @@
+        // FIX: esc_html( $settings['admin_favicon'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<meta name="msapplication-TileImage" content="' . esc_url($settings['admin_favicon']) . '" />' . "\n";
```

### ⚫ XSS — `includes/features/editor-features-classic.php:1` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/features/editor-features-classic.php
+++ b/includes/features/editor-features-classic.php
@@ -1 +1 @@
+// FIX: esc_html( $_REQUEST['ppc-tab'] )   /* or esc_attr / wp_kses_post depending on context */
 <h3 class="editor-features-classic-show" <?php if (empty($_REQUEST['ppc-tab']) || (!empty($_REQUEST['ppc-tab']) && ('classic' != $_REQUEST['ppc-tab']))) echo 'style="display:none;"';?> data-post_type="<?php echo esc_attr($type_obj->name); ?>"><?php echo sprintf( esc_html__('Classic Editor %s Restrictions', 'capability-manager-enhanced'), esc_html__($type_obj->labels->singular_name)); ?></h3>
```

### ⚫ XSS — `includes/features/editor-features-classic.php:2` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/features/editor-features-classic.php
+++ b/includes/features/editor-features-classic.php
@@ -2 +2 @@
+// FIX: esc_html( $_REQUEST['ppc-tab'] )   /* or esc_attr / wp_kses_post depending on context */
 <table class="wp-list-table widefat fixed striped pp-capability-menus-select editor-features-classic" <?php if (empty($_REQUEST['ppc-tab']) || ('classic' != $_REQUEST['ppc-tab'])) echo 'style="display:none;"';?> data-post_type="<?php echo esc_attr($type_obj->name); ?>">
```

### ⚫ XSS — `includes/features/editor-features-gutenberg.php:1` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/features/editor-features-gutenberg.php
+++ b/includes/features/editor-features-gutenberg.php
@@ -1 +1 @@
+// FIX: esc_html( $_REQUEST['ppc-tab'] )   /* or esc_attr / wp_kses_post depending on context */
 <h3 class="editor-features-gutenberg-show" <?php if (!empty($_REQUEST['ppc-tab']) && ('gutenberg' !== $_REQUEST['ppc-tab'])) echo 'style="display:none;"';?> data-post_type="<?php echo esc_attr($type_obj->name); ?>"><?php echo sprintf( esc_html__('Gutenberg Editor %s Restrictions', 'capability-manager-enhanced'), esc_html__($type_obj->labels->singular_name)); ; ?></h3>
```

### ⚫ XSS — `includes/features/editor-features-gutenberg.php:2` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/features/editor-features-gutenberg.php
+++ b/includes/features/editor-features-gutenberg.php
@@ -2 +2 @@
+// FIX: esc_html( $_REQUEST['ppc-tab'] )   /* or esc_attr / wp_kses_post depending on context */
 <table class="wp-list-table widefat fixed striped pp-capability-menus-select editor-features-gutenberg" <?php if (!empty($_REQUEST['ppc-tab']) && ('gutenberg' != $_REQUEST['ppc-tab'])) echo 'style="display:none;"';?> data-post_type="<?php echo esc_attr($type_obj->name); ?>">
```

### ⚫ XSS — `includes/features/editor-features.php:95` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/features/editor-features.php
+++ b/includes/features/editor-features.php
@@ -95 +95 @@
+                                // FIX: esc_html( $_REQUEST['ppc-tab'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="hidden" name="ppc-tab" value="<?php echo (!empty($_REQUEST['ppc-tab'])) ? sanitize_key($_REQUEST['ppc-tab']) : 'gutenberg';?>" />
```

### ⚫ XSS — `includes/roles/class/class-pp-roles-list-table.php:582` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/roles/class/class-pp-roles-list-table.php
+++ b/includes/roles/class/class-pp-roles-list-table.php
@@ -582 +582 @@
+            // FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="orderby" value="' . esc_attr(sanitize_text_field($_REQUEST['orderby'])) . '" />';
```

### ⚫ XSS — `includes/roles/class/class-pp-roles-list-table.php:585` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/roles/class/class-pp-roles-list-table.php
+++ b/includes/roles/class/class-pp-roles-list-table.php
@@ -585 +585 @@
+            // FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="order" value="' . esc_attr(sanitize_key($_REQUEST['order'])) . '" />';
```

### ⚫ XSS — `includes/roles/class/class-pp-roles-list-table.php:588` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/roles/class/class-pp-roles-list-table.php
+++ b/includes/roles/class/class-pp-roles-list-table.php
@@ -588 +588 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="page" value="' . esc_attr(sanitize_key($_REQUEST['page'])) . '" />';
```

### ⚫ XSS — `includes/roles/class/class-pp-roles-list-table.php:591` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/roles/class/class-pp-roles-list-table.php
+++ b/includes/roles/class/class-pp-roles-list-table.php
@@ -591 +591 @@
+            // FIX: esc_html( $_REQUEST['view'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="view" value="' . esc_attr(sanitize_key($_REQUEST['view'])) . '" />';
```

---

```
======================================
Round Summary

Target:          capability-manager-enhanced
Version:         2.45.0
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 13
Root Cause:      echo '<div id="error" class="error"><p><strong>' . $message . '</strong></p></di
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

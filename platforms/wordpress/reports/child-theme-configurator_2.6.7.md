# Vulnerability Scan Report — `child-theme-configurator` v2.6.7

- Generated: 2026-07-29 12:04:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c52d6bad5e4b2cd0a80762724cb1df5dee0ddbdd42ba47f955ece50a402e2915`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 1 |
| ⚪ needs_review | 7 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `includes/classes/Admin.php:1544` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/classes/Admin.php
+++ b/includes/classes/Admin.php
@@ -1544 +1544 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $movefile = wp_handle_upload( $uploadedfile, $upload_overrides );
```

### 🟠 XSS — `includes/classes/Upgrade.php:61` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches printf with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches printf

**Suggested fix (diff):**

```diff
--- a/includes/classes/Upgrade.php
+++ b/includes/classes/Upgrade.php
@@ -61 +61 @@
+            // FIX: esc_html( $_GET[ 'invalidkey' ] )   /* or esc_attr / wp_kses_post depending on context */
             if ( isset( $_GET[ 'invalidkey' ] ) ):?><div class="notice-error notice is-dismissible"><p><?php printf( __( 'Sorry, we could not validate your Update Key. Please try again or, if you need assistance, please %s', 'child-theme-configurator' ), sprintf( '<a href="%s/contact/" target="_blank">%s</a>', LILAEAMEDIA_URL, __( 'contact us.', 'child-theme-configurator' ) ) ); ?></p></div><?php endif;
```

### 🟡 SSRF — `includes/classes/Upgrade.php:154` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/Upgrade.php
+++ b/includes/classes/Upgrade.php
@@ -154 +154 @@
+// FIX: wp_http_validate_url( $result ) + host allowlist before the request
 $result = wp_remote_get(
```

### ⚪ XSS — `includes/forms/tabs.php:10` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/tabs.php
+++ b/includes/forms/tabs.php
@@ -10 +10 @@
+                    // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
                     class="nav-tab<?php echo 'parent_child_options' == $active_tab ? ' nav-tab-active' : ''; ?>">
```

### ⚪ XSS — `includes/forms/tabs.php:13` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/tabs.php
+++ b/includes/forms/tabs.php
@@ -13 +13 @@
+                    // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                     class="nav-tab <?php $this->maybe_disable(); echo 'query_selector_options' == $active_tab ? ' nav-tab-active' : ''; ?>">
```

### ⚪ XSS — `includes/forms/tabs.php:16` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/tabs.php
+++ b/includes/forms/tabs.php
@@ -16 +16 @@
+                    // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                     class="nav-tab <?php $this->maybe_disable(); echo 'rule_value_options' == $active_tab ? ' nav-tab-active' : ''; ?>">
```

### ⚪ XSS — `includes/forms/tabs.php:21` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/tabs.php
+++ b/includes/forms/tabs.php
@@ -21 +21 @@
+                    // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                     class="nav-tab <?php $this->maybe_disable(); echo 'import_options' == $active_tab ? ' nav-tab-active' : ''; ?>">
```

### ⚪ XSS — `includes/forms/tabs.php:25` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/tabs.php
+++ b/includes/forms/tabs.php
@@ -25 +25 @@
+                    // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                     class="nav-tab <?php $this->maybe_disable(); echo 'view_parnt_options' == $active_tab ? ' nav-tab-active' : ''; ?>">
```

### ⚪ XSS — `includes/forms/tabs.php:28` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/tabs.php
+++ b/includes/forms/tabs.php
@@ -28 +28 @@
+                    // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                     class="nav-tab <?php $this->maybe_disable(); echo 'view_child_options' == $active_tab ? ' nav-tab-active' : ''; ?>">
```

### ⚪ XSS — `includes/forms/tabs.php:32` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/tabs.php
+++ b/includes/forms/tabs.php
@@ -32 +32 @@
+    // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
     ?><a id="file_options" href="" class="nav-tab <?php $this->maybe_disable(); echo 'file_options' == $active_tab ? ' nav-tab-active' : ''; ?>">
```

## Cross-verified false positives

### ⚫ XSS — `includes/classes/Admin.php:394` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/Admin.php
+++ b/includes/classes/Admin.php
@@ -394 +394 @@
+            // FIX: esc_html( $analysis )   /* or esc_attr / wp_kses_post depending on context */
             die( json_encode( $analysis->get_analysis() ) );
```

---

```
======================================
Round Summary

Target:          child-theme-configurator
Version:         2.6.7
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      10  FalsePositives(x-verified): 1
Root Cause:      $movefile = wp_handle_upload( $uploadedfile, $upload_overrides );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

# Vulnerability Scan Report — `advanced-301-and-302-redirect` v1.8.1

- Generated: 2026-07-25 10:04:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3e8f3dda2999038800ad9b9e8905079dcc355cb827177937a7c5a5a5c043059f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🔵 inconclusive_authgated | 3 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `include/main-page.php:39` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/main-page.php
+++ b/include/main-page.php
@@ -39 +39 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $form_submit_name_exists_check )   /* never interpolate raw */
 $form_submit_name_exists_check = $wpdb->query("SELECT slug FROM " . $yydev_redirect_table_name . " WHERE slug = '{$form_slug_name}' ");
```

### 🟡 SQLI — `include/secondary-page.php:189` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/secondary-page.php
+++ b/include/secondary-page.php
@@ -189 +189 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $checking_if_request_already_exists )   /* never interpolate raw */
 $checking_if_request_already_exists = $wpdb->query("SELECT * FROM " . $yydev_secondary_table_name . " where request_url = '{$request_url}'");
```

### 🟢 OPEN_REDIRECT — `include/redirect-page.php:47` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [interprocedural (param $do_redirect)]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/include/redirect-page.php
+++ b/include/redirect-page.php
@@ -47 +47 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $do_redirect, home_url() ) )
 header ('Location: ' . $do_redirect);
```

### 🟢 HEADER_INJECTION — `include/redirect-page.php:47` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $do_redirect)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/include/redirect-page.php
+++ b/include/redirect-page.php
@@ -47 +47 @@
+// FIX: strip CR/LF and sanitize before header( $do_redirect )
 header ('Location: ' . $do_redirect);
```

### 🟢 OPEN_REDIRECT — `include/redirect-page.php:65` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [interprocedural (param $do_redirect)]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/include/redirect-page.php
+++ b/include/redirect-page.php
@@ -65 +65 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $do_redirect, home_url() ) )
 header ('Location: ' . $do_redirect);
```

### 🟢 HEADER_INJECTION — `include/redirect-page.php:65` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $do_redirect)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/include/redirect-page.php
+++ b/include/redirect-page.php
@@ -65 +65 @@
+// FIX: strip CR/LF and sanitize before header( $do_redirect )
 header ('Location: ' . $do_redirect);
```

### 🔵 XSS — `include/secondary-page.php:341` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/include/secondary-page.php
+++ b/include/secondary-page.php
@@ -341 +341 @@
+    // FIX: esc_html( $view_all_mode )   /* or esc_attr / wp_kses_post depending on context */
     <h2 class="isplay-inline"><?php if( $view_all_mode ) { echo 'All Redirects'; } else { echo 'Edit 301/302 Redirects'; } ?> <a class="go-back-button" href="<?php echo $plugin_page_url; ?>">Go Back</a></h2>
```

### 🔵 XSS — `include/secondary-page.php:446` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/include/secondary-page.php
+++ b/include/secondary-page.php
@@ -446 +446 @@
-    <h2><?php if( $view_all_mode ) { echo 'All Redirects'; } else { echo 'Edit Redirects'; } ?></h2>     
+    // FIX: esc_html( $view_all_mode )   /* or esc_attr / wp_kses_post depending on context */
+    <h2><?php if( $view_all_mode ) { echo 'All Redirects'; } else { echo 'Edit Redirects'; } ?></h2>
```

### 🔵 XSS — `include/secondary-page.php:450` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/include/secondary-page.php
+++ b/include/secondary-page.php
@@ -450 +450 @@
+    // FIX: esc_html( $view_all_mode )   /* or esc_attr / wp_kses_post depending on context */
     <form method="POST" action="<?php echo $view_all_mode ? $plugin_page_url . '&view=secondary&view_all=1' : ''; ?>">
```

## Cross-verified false positives

### ⚫ XSS — `include/functions.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -50 +50 @@
+        // FIX: esc_html( $_GET['message'] )   /* or esc_attr / wp_kses_post depending on context */
         echo "<div class='output-messsage'> " . htmlentities($_GET['message']) . " </div>";
```

### ⚫ XSS — `include/functions.php:54` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/functions.php
+++ b/include/functions.php
@@ -54 +54 @@
+        // FIX: esc_html( $_GET['error-message'] )   /* or esc_attr / wp_kses_post depending on context */
         echo "<div class='error-messsage'><b>Error:</b> " .  htmlentities($_GET['error-message']) . " </div>";
```

### ⚫ XSS — `include/secondary-page.php:555` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/include/secondary-page.php
+++ b/include/secondary-page.php
@@ -555 +555 @@
+                    // FIX: esc_html( $plugin_page_url )   /* or esc_attr / wp_kses_post depending on context */
                     <a class="remove-secondary-form-image remove-form" href="<?php echo $plugin_page_url . "&view=secondary&remove-secondary-form=1" . ( $view_all_mode ? "&view_all=1" : "&id=" . $secondary_page_id ) . "&secondary_id=" . intval($secondary_data_info->id); ; ?>">
```

---

```
======================================
Round Summary

Target:          advanced-301-and-302-redirect
Version:         1.8.1
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      9  FalsePositives(x-verified): 3
Root Cause:      $form_submit_name_exists_check = $wpdb->query("SELECT slug FROM " . $yydev_redir
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

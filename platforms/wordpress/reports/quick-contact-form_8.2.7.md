# Vulnerability Scan Report — `quick-contact-form` v8.2.7

- Generated: 2026-08-23 02:58:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e70fd6c0624fe6fc45ba80a15506c4df24da69412edd98ea842ee8b53f9e2d00`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 14 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🔶 axis_review | 2 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 18 |
| 🔵 inconclusive_authgated | 16 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 6 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `control/post-smtp-notice/recommend-post-smtp-base.php:363` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/control/post-smtp-notice/recommend-post-smtp-base.php
+++ b/control/post-smtp-notice/recommend-post-smtp-base.php
@@ -363 +363 @@
+        // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
         error_log( 'POST data: ' . print_r( $_POST, true ) );
```

### 🟠 FILE_UPLOAD — `legacy/functions/qcf_process_form.php:411` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/legacy/functions/qcf_process_form.php
+++ b/legacy/functions/qcf_process_form.php
@@ -411 +411 @@
+                // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                 $movefile = wp_handle_upload( $uploadedfile, $upload_overrides );
```

### 🟠 OPTIONS_WRITE — `messages.php:116` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches delete_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/messages.php
+++ b/messages.php
@@ -116 +116 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     if (isset($_POST['qcf_reset_message'.$id])) delete_option('qcf_messages'.$id);
```

### 🟠 OPTIONS_WRITE — `messages.php:149` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/messages.php
+++ b/messages.php
@@ -149 +149 @@
-        update_option('qcf_messages'.$id, $message ); 
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
+        update_option('qcf_messages'.$id, $message );
```

### 🟠 XSS — `messages.php:204` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/messages.php
+++ b/messages.php
@@ -204 +204 @@
+// FIX: esc_html( $dashboard )   /* or esc_attr / wp_kses_post depending on context */
 echo $dashboard;
```

### 🟠 XSS — `messages.php:210` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/messages.php
+++ b/messages.php
@@ -210 +210 @@
+// FIX: esc_html( $dashboard )   /* or esc_attr / wp_kses_post depending on context */
 echo $dashboard;
```

### 🟠 XSS — `settings.php:1748` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $message); second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1748 +1748 @@
+        // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
         echo '<div class="updated"><p>'.$message.'</p></div>';
```

### 🟠 OPTIONS_WRITE — `settings.php:1927` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $clone/$id)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1927 +1927 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     $update = qcf_get_stored_options ($clone);update_option( 'qcf_settings'.$id, $update );
```

### 🟠 OPTIONS_WRITE — `settings.php:1928` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $clone/$id)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1928 +1928 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     $update = qcf_get_stored_attach ($clone);update_option( 'qcf_attach'.$id, $update );
```

### 🟠 OPTIONS_WRITE — `settings.php:1929` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $clone/$id)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1929 +1929 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     $update = qcf_get_stored_style($clone);update_option( 'qcf_style'.$id, $update );
```

### 🟠 OPTIONS_WRITE — `settings.php:1930` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $clone/$id)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1930 +1930 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     $update = qcf_get_stored_reply ($clone);update_option( 'qcf_reply'.$id, $update );
```

### 🟠 OPTIONS_WRITE — `settings.php:1931` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $clone/$id)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1931 +1931 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     $update = qcf_get_stored_error ($clone);update_option( 'qcf_error'.$id, $update );
```

### 🟠 OPTIONS_WRITE — `settings.php:1932` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $clone/$id)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1932 +1932 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     $update = qcf_get_stored_autoresponder ($clone);update_option( 'qcf_autoresponder'.$id, $update );
```

### 🟠 XSS — `settings.php:1974` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $current)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1974 +1974 @@
+        // FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
         echo "<a class='nav-tab$class' href='?page=quick-contact-form/settings.php&tab=$tab'>$name</a>";
```

### 🟡 XSS — `legacy/messages.php:328` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/legacy/messages.php
+++ b/legacy/messages.php
@@ -328 +328 @@
+// FIX: esc_html( $dashboard )   /* or esc_attr / wp_kses_post depending on context */
 echo $dashboard;
```

### 🟡 XSS — `settings.php:1100` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1100 +1100 @@
+// FIX: esc_html( $form )   /* or esc_attr / wp_kses_post depending on context */
 echo $form;
```

### 🟡 XSS — `settings.php:1514` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1514 +1514 @@
+// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 echo $content;
```

### 🟢 OPTIONS_WRITE — `legacy/options.php:317` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $id)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/legacy/options.php
+++ b/legacy/options.php
@@ -317 +317 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'qcf_reply' . $id, $send );
```

### 🟢 XSS — `legacy/settings.php:1413` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $message)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -1413 +1413 @@
+// FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="' . $class . '"><p>' . $message . '</p></div>';
```

### 🟢 OPTIONS_WRITE — `legacy/settings.php:1583` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $clone/$id)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -1583 +1583 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'qcf_settings' . $id, $update );
```

### 🟢 OPTIONS_WRITE — `legacy/settings.php:1587` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $clone/$id)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -1587 +1587 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'qcf_style' . $id, $update );
```

### 🟢 OPTIONS_WRITE — `legacy/settings.php:1591` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $clone/$id)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/legacy/settings.php
+++ b/legacy/settings.php
@@ -1591 +1591 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'qcf_error' . $id, $update );
```

### 🟢 OPTIONS_WRITE — `options.php:333` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $id)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -333 +333 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'qcf_reply'.$id, $send );
```

### 🟢 OPTIONS_WRITE — `settings.php:21` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -21 +21 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'qcf_setup', $qcf_setup);
```

### 🟢 OPTIONS_WRITE — `settings.php:35` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -35 +35 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'qcf_setup', $qcf_setup);
```

### 🟢 OPTIONS_WRITE — `settings.php:46` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -46 +46 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('qcf_setup', $qcf_setup);
```

### 🟢 XSS — `settings.php:382` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -382 +382 @@
+// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 echo $content;
```

### 🟢 OPTIONS_WRITE — `settings.php:1085` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1085 +1085 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('qpp_key', $qppkey);
```

### 🟢 OPTIONS_WRITE — `settings.php:1119` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1119 +1119 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('qpp_key', $qppkey);
```

### 🟢 OPTIONS_WRITE — `settings.php:1137` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1137 +1137 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'qcf_mailinglist', $list );
```

### 🟢 OPTIONS_WRITE — `settings.php:1152` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1152 +1152 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'qcf_activecampaign', $list );
```

### 🟢 OPTIONS_WRITE — `settings.php:1197` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1197 +1197 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('qpp_key',$qppkey);
```

### 🟢 XSS — `settings.php:1314` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1314 +1314 @@
+// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 echo $content;
```

### 🟢 OPTIONS_WRITE — `settings.php:1554` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1554 +1554 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'qcf_emailmessage', $auto );
```

### 🟢 OPTIONS_WRITE — `settings.php:1784` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1784 +1784 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'qcf_setup', $qcf_setup);
```

### 🔵 OPTIONS_WRITE — `settings.php:63` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -63 +63 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		if($akismet->isKeyValid()) {qcf_admin_notice("Valid Akismet API Key. All messages will now be checked against the Akismet database.");update_option('qcf_akismet', $apikey);}
```

### 🔵 OPTIONS_WRITE — `settings.php:225` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -225 +225 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'qcf_settings'.$id, $qcf);
```

### 🔵 OPTIONS_WRITE — `settings.php:231` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -231 +231 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         delete_option('qcf_settings'.$id);
```

### 🔵 OPTIONS_WRITE — `settings.php:406` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -406 +406 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'qcf_attach'.$id, $attach);
```

### 🔵 OPTIONS_WRITE — `settings.php:412` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -412 +412 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         delete_option('qcf_attach'.$id);
```

### 🔵 OPTIONS_WRITE — `settings.php:555` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -555 +555 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'qcf_style'.$id, $style);
```

### 🔵 OPTIONS_WRITE — `settings.php:560` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -560 +560 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         delete_option('qcf_style'.$id);
```

### 🔵 OPTIONS_WRITE — `settings.php:818` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -818 +818 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('qcf_reply'.$id, $reply);
```

### 🔵 OPTIONS_WRITE — `settings.php:823` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -823 +823 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         delete_option('qcf_reply'.$id);
```

### 🔵 OPTIONS_WRITE — `settings.php:955` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -955 +955 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'qcf_error'.$id, $error );
```

### 🔵 OPTIONS_WRITE — `settings.php:960` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -960 +960 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         delete_option('qcf_error'.$id);
```

### 🔵 OPTIONS_WRITE — `settings.php:1166` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1166 +1166 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'qcf_redirect'.$id, $qcf_redirect);
```

### 🔵 OPTIONS_WRITE — `settings.php:1180` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1180 +1180 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'qcf_emails'.$id, $emails);
```

### 🔵 OPTIONS_WRITE — `settings.php:1357` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1357 +1357 @@
-        update_option('qcf_newlist', $message ); 
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
+        update_option('qcf_newlist', $message );
```

### 🔵 OPTIONS_WRITE — `settings.php:1600` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1600 +1600 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'qcf_autoresponder'.$id, $auto );
```

### 🔵 OPTIONS_WRITE — `settings.php:1605` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1605 +1605 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         delete_option('qcf_autoresponder'.$id);
```

### ⚪ XSS — `messages.php:83` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/messages.php
+++ b/messages.php
@@ -83 +83 @@
+		// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 		if ($tab) echo "<a class='nav-tab$class' href='?page=quick-contact-form/messages.php&tab=".$tab."'>$tab</a>";
```

### ⚪ OPTIONS_WRITE — `settings.php:1738` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1738 +1738 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     delete_option('qcf_settings'.$id);
```

### ⚪ OPTIONS_WRITE — `settings.php:1739` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1739 +1739 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     delete_option('qcf_reply'.$id);
```

### ⚪ OPTIONS_WRITE — `settings.php:1740` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1740 +1740 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     delete_option('qcf_error'.$id);
```

### ⚪ OPTIONS_WRITE — `settings.php:1741` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1741 +1741 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     delete_option('qcf_style'.$id);
```

### ⚪ OPTIONS_WRITE — `settings.php:1742` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/settings.php
+++ b/settings.php
@@ -1742 +1742 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     delete_option('qcf_attach'.$id);
```

### 🟣 BROKEN_ACCESS_CONTROL — `legacy/quick-contact-form.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:qcf_validate_form`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler qcf_validate_form_callback() dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `legacy/functions/qcf_process_form.php:384` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in qcf_handle_attachments (reach=AJAX-NOPRIV) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `legacy/functions/qcf_validate_form_callback.php:2` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `runtime-decided call`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler qcf_validate_form_callback is [NO-GUARD | HIGH] with guard=wp_ajax_nopriv_qcf_validate_form,wp_ajax_qcf_validate_form and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `control/post-smtp-notice/recommend-post-smtp-base.php:396` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/control/post-smtp-notice/recommend-post-smtp-base.php
+++ b/control/post-smtp-notice/recommend-post-smtp-base.php
@@ -396 +396 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( "https://connect.postmansmtp.com/wp-json/update/v1/update?site_url={$site_url}&status={$status}&plugin_slug={$plugin_slug}", array(
```

### ⚫ XSS — `legacy/functions/qcf_validate_form_callback.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/legacy/functions/qcf_validate_form_callback.php
+++ b/legacy/functions/qcf_validate_form_callback.php
@@ -33 +33 @@
+// FIX: esc_html( $json )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $json );
```

### ⚫ SSRF — `control/post-smtp-notice/recommend-post-smtp-admin-notice.php:179` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/control/post-smtp-notice/recommend-post-smtp-admin-notice.php
+++ b/control/post-smtp-notice/recommend-post-smtp-admin-notice.php
@@ -179 +179 @@
+        // FIX: wp_http_validate_url( $response ) + host allowlist before the request
         $response = wp_remote_post( "https://connect.postmansmtp.com/wp-json/update/v1/update?site_url={$site_url}&status={$status}&plugin_slug={$plugin_slug}", array(
```

---

```
======================================
Round Summary

Target:          quick-contact-form
Version:         8.2.7
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      60  FalsePositives(x-verified): 3
Root Cause:      error_log( 'POST data: ' . print_r( $_POST, true ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

# Vulnerability Scan Report — `name-directory` v1.33.1

- Generated: 2026-07-26 13:32:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `45de85adb4b086e979b389cc8753cf95c157d9b0383495c8c24f507ad162db2b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 7 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 6 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 9 |

## Findings (candidates / confirmed)

### 🟠 XSS — `shortcode.php:428` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/shortcode.php
+++ b/shortcode.php
@@ -428 +428 @@
+// FIX: esc_html( $num_names )   /* or esc_attr / wp_kses_post depending on context */
 echo sprintf(__('There are currently %d names in this directory', 'name-directory'), $num_names);
```

### 🟠 XSS — `shortcode.php:431` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/shortcode.php
+++ b/shortcode.php
@@ -431 +431 @@
+// FIX: esc_html( $num_names )   /* or esc_attr / wp_kses_post depending on context */
 echo sprintf(__('There is currently %d %s in this directory', 'name-directory'), $num_names, $directory['name_term_singular']);
```

### 🟠 XSS — `shortcode.php:441` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/shortcode.php
+++ b/shortcode.php
@@ -441 +441 @@
+// FIX: esc_html( $num_names )   /* or esc_attr / wp_kses_post depending on context */
 echo sprintf(__('There are %d names in this directory containing the search term %s.', 'name-directory'), $num_names, "<em>" . stripslashes($search_value) . "</em>");
```

### 🟠 XSS — `shortcode.php:444` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/shortcode.php
+++ b/shortcode.php
@@ -444 +444 @@
+// FIX: esc_html( $num_names )   /* or esc_attr / wp_kses_post depending on context */
 echo sprintf(__('There is currently %d %s in this directory containing the search term %s.', 'name-directory'), $num_names, $directory['name_term_singular'], "<em>" . stripslashes($search_value) . "</em>");
```

### 🟠 XSS — `shortcode.php:455` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/shortcode.php
+++ b/shortcode.php
@@ -455 +455 @@
+// FIX: esc_html( $num_names )   /* or esc_attr / wp_kses_post depending on context */
 echo sprintf(__('Showing %d most recent names in this directory', 'name-directory'), $num_names);
```

### 🟠 XSS — `shortcode.php:465` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/shortcode.php
+++ b/shortcode.php
@@ -465 +465 @@
+// FIX: esc_html( $num_names )   /* or esc_attr / wp_kses_post depending on context */
 echo sprintf(__('There is currently %d %s in this directory beginning with the letter %s.', 'name-directory'), $num_names, strtolower(__('Name', 'name-directory')), $name_filter['character']);
```

### 🟠 XSS — `shortcode.php:471` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/shortcode.php
+++ b/shortcode.php
@@ -471 +471 @@
+// FIX: esc_html( $num_names )   /* or esc_attr / wp_kses_post depending on context */
 echo sprintf(__('There is currently %d %s in this directory beginning with the letter %s.', 'name-directory'), $num_names, $directory['name_term_singular'], $name_filter['character']);
```

### 🟡 LFI — `shortcode.php:150` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/shortcode.php
+++ b/shortcode.php
@@ -150 +150 @@
+// FIX: use an allowlist; validate_file($recaptcha_verify_response) and restrict to a known base dir
 $recaptcha_verify_response = file_get_contents(sprintf('https://www.google.com/recaptcha/api/siteverify?secret=%s&response=%s',
```

### 🟡 XSS — `shortcode.php:523` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/shortcode.php
+++ b/shortcode.php
@@ -523 +523 @@
+// FIX: esc_html( $this_letter )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="name_directory_character_header">' . $this_letter . '</div>';
```

### 🔵 SQLI — `admin.php:107` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -107 +107 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $name )   /* never interpolate raw */
         $name = $wpdb->get_var(sprintf("SELECT `name` FROM %s WHERE id=%d", $name_directory_table_directory, $delete_dir));
```

### 🔵 SQLI — `admin.php:545` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches wpdb->get_var, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -545 +545 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $name )   /* never interpolate raw */
         $name = $wpdb->get_var(sprintf("SELECT `name` FROM %s WHERE id=%d", $name_directory_table_directory_name, $_GET['delete_name']));
```

### 🔵 XSS — `admin.php:555` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -555 +555 @@
+            // FIX: esc_html( $_POST['name'] )   /* or esc_attr / wp_kses_post depending on context */
             echo name_directory_get_csrf_error_message($_POST['name']);
```

### 🔵 XSS — `admin.php:583` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -583 +583 @@
+            // FIX: esc_html( $refresh_url )   /* or esc_attr / wp_kses_post depending on context */
             echo ' <a href="' . $refresh_url . '">' . __('Refresh now', 'name-directory') . '</a></small>';
```

### 🔵 XSS — `admin.php:598` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -598 +598 @@
+            // FIX: esc_html( $_POST['name'] )   /* or esc_attr / wp_kses_post depending on context */
             echo name_directory_get_csrf_error_message($_POST['name']);
```

### 🔵 SQLI — `admin.php:716` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches wpdb->get_row, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -716 +716 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $name )   /* never interpolate raw */
         $name = $wpdb->get_row(sprintf("SELECT * FROM `%s` WHERE `id` = %d",
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin.php:7` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:name_directory_ajax_names`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax name_directory_names() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin.php:581` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -581 +581 @@
+            // FIX: esc_html( $_POST['name'] )   /* or esc_attr / wp_kses_post depending on context */
             echo sprintf(__('Name %s updated', 'name-directory'), "<i>" . esc_html($_POST['name']) . "</i>");
```

### ⚫ XSS — `admin.php:634` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -634 +634 @@
+            // FIX: esc_html( $_POST['name'] )   /* or esc_attr / wp_kses_post depending on context */
             printf(__('New name %s added', 'name-directory'), '<i>' . esc_html($_POST['name']) . '</i> ');
```

### ⚫ XSS — `admin.php:749` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -749 +749 @@
+                        // FIX: esc_html( $_GET['edit_name'] )   /* or esc_attr / wp_kses_post depending on context */
                         echo '<input type="hidden" name="name_id" id="edit_name_id" value="' . intval($_GET['edit_name']) . '">';
```

### ⚫ XSS — `admin.php:771` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -771 +771 @@
+                // FIX: esc_html( $name['name'] )   /* or esc_attr / wp_kses_post depending on context */
                 <td width="82%"><input type="text" name="name" value="<?php echo esc_html($name['name']); ?>" size="20" class="name_directory_widest"></td>
```

### ⚫ XSS — `admin.php:779` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -779 +779 @@
+                        // FIX: esc_html( $name['description'] )   /* or esc_attr / wp_kses_post depending on context */
                         echo '<textarea name="description" rows="5" class="name_directory_widest">' . esc_textarea($name['description']) . '</textarea>';
```

### ⚫ XSS — `admin.php:806` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -806 +806 @@
+                // FIX: esc_html( $name['submitted_by'] )   /* or esc_attr / wp_kses_post depending on context */
                 <td><input type="text" name="submitted_by" value="<?php echo esc_html($name['submitted_by']); ?>" size="20" class="name_directory_widest"></td>
```

### ⚫ XSS — `admin.php:1030` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -1030 +1030 @@
+    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <form name="add_name" method="post" action="<?php echo sprintf("%s?page=%s&sub=quick-import&quicknonce=%s", admin_url('admin.php'), sanitize_text_field($_GET['page']), $wp_nonce); ?>">
```

### ⚫ SQLI — `admin.php:1257` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -1257 +1257 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $directory )   /* never interpolate raw */
     $directory = $wpdb->get_row("SELECT * FROM " . $name_directory_table_directory . " WHERE `id` = " . intval($_GET['dir']), ARRAY_A);
```

### ⚫ XSS — `admin.php:1265` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -1265 +1265 @@
+        // FIX: esc_html( $entry['name'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<tr><td>' . esc_html($entry['name']) . '</td><td>' . esc_html($description) . '</td><td>' . esc_html($entry['submitted_by']) . '</td></tr>';
```

---

```
======================================
Round Summary

Target:          name-directory
Version:         1.33.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      16  FalsePositives(x-verified): 9
Root Cause:      echo sprintf(__('There are currently %d names in this directory', 'name-director
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

# Vulnerability Scan Report — `sirv` v8.2.5

- Generated: 2026-09-06 22:36:28Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1df2409fc30bea90cff8e77bf7b35343dfd2d41eec83b82556d2dbad87f72035`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 8 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🔶 axis_review | 3 |
| 🟣 authz_review | 14 |
| 🧭 sweep_review | 1 |
| 🟢 likely_true_positive_dataflow | 14 |
| 🟣 authz_review | 14 |
| ⚪ needs_review | 8 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 23 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `sirv.php:1018` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -1018 +1018 @@
+  // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
   if (!get_option('SIRV_FOLDER')) update_option('SIRV_FOLDER', 'WP_' . $domain);
```

### 🟠 PATH_TRAVERSAL — `sirv.php:5249` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches file_put_contents with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -5249 +5249 @@
+  // FIX: sanitize_file_name( basename( $tmp_filepath ) ) + base-dir containment check
   file_put_contents($tmp_filepath, $binPart, FILE_APPEND);
```

### 🟠 OPTIONS_WRITE — `sirv.php:5785` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -5785 +5785 @@
+  // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
   update_option($notice_id, $dismiss_type);
```

### 🟠 XSS — `sirv.php:5787` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -5787 +5787 @@
+  // FIX: esc_html( $notice_id )   /* or esc_attr / wp_kses_post depending on context */
   echo 'Notice ' . $notice_id . ' set status to ' . $dismiss_type;
```

### 🟠 OPTIONS_WRITE — `sirv.php:6103` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -6103 +6103 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       update_option('SIRV_ACCOUNT_EMAIL', sanitize_email($email));
```

### 🟠 XSS — `sirv.php:6207` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -6207 +6207 @@
+      // FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
       echo Report::generateFailedImagesHTMLReport($data, $error_id);
```

### 🟠 SSRF — `sirv.php:7297` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `curl_exec`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches curl_exec with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [interprocedural (param $url)]: taint reaches curl_exec

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -7297 +7297 @@
+    // FIX: wp_http_validate_url( $data ) + host allowlist before the request
     $data = curl_exec($curl);
```

### 🟠 OPTIONS_WRITE — `sirv.php:7387` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -7387 +7387 @@
+  // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
   update_option('SIRV_TROUBLESHOOTING_ISSUES_STATUS', htmlentities($status_data, ENT_NOQUOTES), 'no');
```

### 🟡 DESERIALIZE — `sirv.php:5555` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -5555 +5555 @@
+// FIX: json_decode($shortcodes[$index]) OR unserialize($shortcodes[$index], ['allowed_classes' => false])
 $shortcodes[$index]['images'] = unserialize($shortcode['images']);
```

### 🟡 SQLI — `sirv.php:5636` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -5636 +5636 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->query("DELETE FROM $sh_table WHERE ID IN($ids)");
```

### 🟢 PATH_TRAVERSAL — `plugdata/includes/classes/report.class.php:23` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $data)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/plugdata/includes/classes/report.class.php
+++ b/plugdata/includes/classes/report.class.php
@@ -23 +23 @@
+// FIX: sanitize_file_name( basename( $f ) ) + base-dir containment check
 fwrite($f, self::_renderTHead($data['fields']));
```

### 🟢 OPTIONS_WRITE — `sirv.php:962` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -962 +962 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 if (!get_option('SIRV_ACCOUNT_EMAIL')) update_option('SIRV_ACCOUNT_EMAIL', '');
```

### 🟢 OPTIONS_WRITE — `sirv.php:1036` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -1036 +1036 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 if( !get_option('SIRV_TROUBLESHOOTING_ISSUES_STATUS') ) update_option('SIRV_TROUBLESHOOTING_ISSUES_STATUS', json_encode(array()), 'no');
```

### 🟢 SQLI — `sirv.php:3495` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [second-order stored->read]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -3495 +3495 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $image )   /* never interpolate raw */
 $image = $wpdb->get_row("
```

### 🟢 LFI — `sirv.php:5198` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $filepath)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -5198 +5198 @@
+// FIX: use an allowlist; validate_file($svg_data) and restrict to a known base dir
 $svg_data = file_get_contents($filepath);
```

### 🟢 PATH_TRAVERSAL — `sirv.php:5203` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $filepath)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -5203 +5203 @@
+// FIX: sanitize_file_name( basename( $filepath ) ) + base-dir containment check
 file_put_contents($filepath, $sanitized_svg);
```

### 🟢 PATH_TRAVERSAL — `sirv.php:5272` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -5272 +5272 @@
+// FIX: sanitize_file_name( basename( $tmp_filepath ) ) + base-dir containment check
 unlink($tmp_filepath);
```

### 🟢 FILE_DELETE — `sirv.php:5272` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -5272 +5272 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 unlink($tmp_filepath);
```

### 🟢 PATH_TRAVERSAL — `sirv.php:5293` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -5293 +5293 @@
+// FIX: sanitize_file_name( basename( $tmp_filepath ) ) + base-dir containment check
 @unlink($tmp_filepath);
```

### 🟢 FILE_DELETE — `sirv.php:5293` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -5293 +5293 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink($tmp_filepath);
```

### 🟢 OPTIONS_WRITE — `sirv.php:5336` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $raw_option_key)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -5336 +5336 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option($option_key, $tmp_filepath);
```

### 🟢 OPTIONS_WRITE — `sirv.php:5353` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $raw_option_key)]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -5353 +5353 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 delete_option($option_key);
```

### 🟢 OPTIONS_WRITE — `sirv.php:6850` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -6850 +6850 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('SIRV_CSS_BACKGROUND_IMAGES', $rendered_css_str);
```

### 🟢 SSRF — `sirv.php:7282` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `curl_init`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $url)]: taint reaches curl_init

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -7282 +7282 @@
+// FIX: wp_http_validate_url( $curl ) + host allowlist before the request
 $curl = curl_init($url);
```

### ⚪ XSS — `plugdata/options.php:105` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/plugdata/options.php
+++ b/plugdata/options.php
@@ -105 +105 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         <a class="nav-tab nav-tab-sirv-settings <?php echo ($active_tab == '#sirv-settings') ? 'nav-tab-active' : '' ?>" href="#sirv-settings" data-link="settings"><span class="dashicons dashicons-admin-generic"></span><span class="sirv-tab-txt">Settings</span></a>
```

### ⚪ XSS — `plugdata/options.php:107` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/plugdata/options.php
+++ b/plugdata/options.php
@@ -107 +107 @@
+          // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
           <a class="nav-tab nav-tab-sirv-woo <?php echo ($active_tab == '#sirv-woo') ? 'nav-tab-active' : '' ?>" href="#sirv-woo" data-link="woo"><span class="dashicons dashicons-cart"></span><span class="sirv-tab-txt">WooCommerce</span></a>
```

### ⚪ XSS — `plugdata/options.php:109` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/plugdata/options.php
+++ b/plugdata/options.php
@@ -109 +109 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         <a class="nav-tab nav-tab-sirv-cache <?php echo ($active_tab == '#sirv-cache') ? 'nav-tab-active' : '' ?>" href="#sirv-cache" data-link="cache"><span class="dashicons dashicons-update"></span><span class="sirv-tab-txt">Synchronization</span></a>
```

### ⚪ XSS — `sirv.php:1273` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -1273 +1273 @@
+  // FIX: esc_html( $notice )   /* or esc_attr / wp_kses_post depending on context */
   echo sirv_get_wp_notice($notice, $notice_id, $notice_type, true, $dismiss_type, $is_renew_status);
```

### ⚪ XSS — `sirv.php:1296` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -1296 +1296 @@
+    // FIX: esc_html( $notice )   /* or esc_attr / wp_kses_post depending on context */
     echo sirv_get_wp_notice($notice, $notice_id, 'warning', false);
```

### ⚪ XSS — `sirv.php:1411` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -1411 +1411 @@
+      // FIX: esc_html( $notice )   /* or esc_attr / wp_kses_post depending on context */
       echo sirv_get_wp_notice($notice, $notice_id, 'info', true, 'noticed');
```

### ⚪ XSS — `sirv.php:2435` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -2435 +2435 @@
+    // FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
     echo $data;
```

### ⚪ SQLI — `sirv.php:5587` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -5587 +5587 @@
+  // FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
   $data = $wpdb->get_row("
```

### 🟣 BROKEN_ACCESS_CONTROL — `sirv.php:4953` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sirv_clear_cache`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax sirv_clear_cache_callback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `sirv.php:5214` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sirv_upload_file_by_chunks`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sirv_upload_file_by_chunks_callback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `sirv.php:5413` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sirv_save_shortcode_in_db`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax sirv_save_shortcode_in_db() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `sirv.php:5569` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sirv_duplicate_shortcodes_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax sirv_duplicate_shortcodes_data() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `sirv.php:5609` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sirv_delete_shortcodes`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax sirv_delete_shortcodes() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `sirv.php:5649` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sirv_update_sc`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sirv_update_sc() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `sirv.php:5746` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sirv_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax sirv_dismiss_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `sirv.php:6083` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sirv_setup_credentials`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sirv_setup_credentials() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `sirv.php:6126` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sirv_disconnect`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax sirv_disconnect() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `sirv.php:6358` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sirv_empty_view_cache`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax sirv_empty_view_cache() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `sirv.php:6449` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sirv_wp_media_library_size`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sirv_wp_media_library_size() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `sirv.php:6700` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sirv_css_images_proccess`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax sirv_css_images_proccess() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `sirv.php:7368` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sirv_save_troubleshooting_issues_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sirv_save_troubleshooting_issues_status() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `sirv.php:7719` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sirv_clear_smv_html_cache`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax sirv_clear_smv_html_cache() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `sirv.php:5636` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $result reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `sirv.php:5724` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `read-only`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:READ-ONLY+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler sirv_check_connection is [NO-GUARD | READ-ONLY+SENSITIVE] with guard=wp_ajax_sirv_check_connection and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `sirv.php:5835` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `read-only`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:READ-ONLY+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler sirv_get_profiles is [NO-GUARD | READ-ONLY+SENSITIVE] with guard=wp_ajax_sirv_get_profiles and no capability check

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `sirv.php:5835` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_sirv_get_profiles -> sirv_get_profiles`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. engine8 sweep: entry point wp_ajax_sirv_get_profiles reaches sirv_get_profiles() with NO authorization guard, and that path touches sirv_getProfilesList() -> sirv_getAPIClient() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ DESERIALIZE — `sirv.php:5502` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/sirv.php
+++ b/sirv.php
@@ -5502 +5502 @@
+// FIX: json_decode($row['images']) OR unserialize($row['images'], ['allowed_classes' => false])
 $row['images'] = unserialize($row['images']);
```

---

```
======================================
Round Summary

Target:          sirv
Version:         8.2.5
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      50  FalsePositives(x-verified): 1
Root Cause:      if (!get_option('SIRV_FOLDER')) update_option('SIRV_FOLDER', 'WP_' . $domain);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

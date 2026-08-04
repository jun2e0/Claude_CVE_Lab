# Vulnerability Scan Report — `wowslider` v8.6

- Generated: 2026-08-04 11:56:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `132ae208e8095c11cf61b1f6d860062547fdf7503d38924ec9a2d257eebee9f7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 6 |
| 🟢 likely_true_positive_dataflow | 9 |
| 🔵 inconclusive_authgated | 4 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin.php:101` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches printf with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches printf

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -101 +101 @@
+// FIX: esc_html( $untrashed )   /* or esc_attr / wp_kses_post depending on context */
 printf(_n('Item restored from the Trash.', '%s items restored from the Trash.', $untrashed), number_format_i18n($untrashed));
```

### 🟠 XSS — `admin.php:106` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches printf with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches printf

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -106 +106 @@
+// FIX: esc_html( $deleted )   /* or esc_attr / wp_kses_post depending on context */
 printf(_n('Item permanently deleted.', '%s items permanently deleted.', $deleted), number_format_i18n($deleted));
```

### 🟢 XSS — `admin.php:86` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches printf

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -86 +86 @@
+// FIX: esc_html( $deleted )   /* or esc_attr / wp_kses_post depending on context */
 printf(_n('Item permanently deleted.', '%s items permanently deleted.', $deleted), number_format_i18n($deleted));
```

### 🟢 LFI — `api.php:95` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $folder)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/api.php
+++ b/api.php
@@ -95 +95 @@
+// FIX: use an allowlist; validate_file($folder) and restrict to a known base dir
 if (preg_match('/<!--\s*Name:(.+?)\s*-->/ui', file_get_contents($folder . 'slider.html'), $match)) $name = trim($match[1]);
```

### 🟢 PATH_TRAVERSAL — `helpers.php:8` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $source)]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/helpers.php
+++ b/helpers.php
@@ -8 +8 @@
+// FIX: sanitize_file_name( basename( $rtval ) ) + base-dir containment check
 $rtval = @copy($source, $destination);
```

### 🟢 PATH_TRAVERSAL — `helpers.php:15` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $source)]: taint reaches rename

**Suggested fix (diff):**

```diff
--- a/helpers.php
+++ b/helpers.php
@@ -15 +15 @@
+// FIX: sanitize_file_name( basename( $source ) ) + base-dir containment check
 if (@rename($source, $destination))
```

### 🟢 PATH_TRAVERSAL — `helpers.php:44` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $source)]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/helpers.php
+++ b/helpers.php
@@ -44 +44 @@
+// FIX: sanitize_file_name( basename( $source ) ) + base-dir containment check
 @copy($source . $item, $destination . $item);
```

### 🟢 FILE_DELETE — `helpers.php:45` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $source)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/helpers.php
+++ b/helpers.php
@@ -45 +45 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink($source . $item);
```

### 🟢 PATH_TRAVERSAL — `helpers.php:63` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/helpers.php
+++ b/helpers.php
@@ -63 +63 @@
+// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 return @unlink($file);
```

### 🟢 FILE_DELETE — `helpers.php:63` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $file)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/helpers.php
+++ b/helpers.php
@@ -63 +63 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 return @unlink($file);
```

### 🟢 FILE_DELETE — `helpers.php:73` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `rmdir`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $file)]: taint reaches rmdir

**Suggested fix (diff):**

```diff
--- a/helpers.php
+++ b/helpers.php
@@ -73 +73 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 if (file_exists($file) && !@rmdir($file))
```

### 🔵 XSS — `admin.php:96` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -96 +96 @@
+            // FIX: esc_html( $ids )   /* or esc_attr / wp_kses_post depending on context */
             echo ' <a href="' . wp_nonce_url('admin.php?page=wowslider/admin.php&amp;slider=' . implode(',', $ids) .'&amp;action=untrash&amp;slider_status=' . $status . '&amp;paged=' . $page, 'untrash') . '" title="' . esc_attr__('Restore this item from the Trash') . '">' . __('Undo') . '</a><br />';
```

### 🔵 FILE_UPLOAD — `admin.php:151` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -151 +151 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $file = wp_handle_upload($_FILES['sliderzip'], array(
```

### 🔵 XSS — `admin.php:167` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -167 +167 @@
+        // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
         <li><a href="<?php echo admin_url('admin.php?page=wowslider-add-new'); ?>"<?php if ($tab == 'upload') echo ' class="current"'; ?>><?php _e('Upload', 'wowslider'); ?></a> |</li>
```

### 🔵 XSS — `admin.php:168` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -168 +168 @@
+        // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
         <li><a href="<?php echo admin_url('admin.php?page=wowslider-add-new&tab=import'); ?>"<?php if ($tab == 'import') echo ' class="current"'; ?>><?php _e('Import from Folder', 'wowslider'); ?></a></li>
```

### ⚪ XSS — `list-table.php:204` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/list-table.php
+++ b/list-table.php
@@ -204 +204 @@
+					// FIX: esc_html( $style )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<td class="column-code"' . $style . '><code>[wowslider id="' . $id . '"]</code>' . ('list' == $mode ? '' : '<br/><small>( ' . __('for templates', 'wowslider') . ': <code>&lt;?php wowslider(' . $id . '); ?&gt;</code>)</small>') . '</td>';
```

### ⚪ XSS — `list-table.php:213` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/list-table.php
+++ b/list-table.php
@@ -213 +213 @@
+					// FIX: esc_html( $style )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<td class="column-images"' . $style . ' ' . ('list' == $mode ? '' : 'style="padding-bottom:7px;"') . '>';
```

### ⚪ XSS — `list-table.php:228` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/list-table.php
+++ b/list-table.php
@@ -228 +228 @@
+                    // FIX: esc_html( $mode )   /* or esc_attr / wp_kses_post depending on context */
                     if ('excerpt' == $mode) echo apply_filters('post_date_column_time', $t_time, null, $column_name, $mode);
```

### ⚪ XSS — `list-table.php:229` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/list-table.php
+++ b/list-table.php
@@ -229 +229 @@
+                    // FIX: esc_html( $t_time )   /* or esc_attr / wp_kses_post depending on context */
                     else echo '<abbr title="' . $t_time . '">' . apply_filters('post_date_column_time', $h_time, null, $column_name, $mode) . '</abbr>';
```

### 🔶 SQL_INJECTION — `api.php:178` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $id reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `api.php:182` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $id reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `api.php:185` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $type reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `api.php:186` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $where reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `api.php:174` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `eval / dynamic code`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:CRITICAL
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: eval / dynamic code (CRITICAL) reached from REST-PARAM in wowslider_delete - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `api.php:179` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `eval / dynamic code`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:CRITICAL
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: eval / dynamic code (CRITICAL) reached from REST-PARAM in wowslider_delete - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `admin.php:155` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -155 +155 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $file['error'], home_url() ) )
 if (isset($file['error'])) exit(wp_redirect(admin_url('admin.php?page=wowslider-add-new&error=1&message=' . urlencode($file['error']))));
```

### ⚫ XSS — `admin.php:119` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -119 +119 @@
+    // FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
     <input type="hidden" name="paged" value="<?php echo esc_attr($page) ?>" />
```

### ⚫ XSS — `admin.php:144` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -144 +144 @@
+        // FIX: esc_html( $_GET['error'] )   /* or esc_attr / wp_kses_post depending on context */
         if (isset($_GET['error'])) echo '<div id="message" class="error"><p>' . htmlspecialchars(urldecode($_GET['message'])) . '</p></div>';
```

### ⚫ XSS — `admin.php:146` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -146 +146 @@
+            // FIX: esc_html( $_GET['message'] )   /* or esc_attr / wp_kses_post depending on context */
             if ($_GET['message']) echo '<div id="message" class="updated"><p>' . str_replace('%s', '<strong>./import/' . htmlspecialchars(urldecode($_GET['message'])) . '</strong>', __('Slider imported from file %s! To add it on the page use the shortcode:', 'wowslider')) . ' <strong><code>[wowslider id="' . (int)$_GET['slider'] . '"]</code></strong></p></div>';
```

### ⚫ XSS — `admin.php:147` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -147 +147 @@
+            // FIX: esc_html( $_GET['slider'] )   /* or esc_attr / wp_kses_post depending on context */
             else echo '<div id="message" class="updated"><p>' . __('Slider added! To add it on the page use the shortcode:', 'wowslider') . ' <strong><code>[wowslider id="' . (int)$_GET['slider'] . '"]</code></strong></p></div>';
```

### ⚫ XSS — `list-table.php:198` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/list-table.php
+++ b/list-table.php
@@ -198 +198 @@
+                    // FIX: esc_html( $status )   /* or esc_attr / wp_kses_post depending on context */
                     if ($status == 'trash') echo htmlspecialchars($data['name']);
```

---

```
======================================
Round Summary

Target:          wowslider
Version:         8.6
Finding:         xss via printf
Status:          likely_true_positive
Candidates:      25  FalsePositives(x-verified): 6
Root Cause:      printf(_n('Item restored from the Trash.', '%s items restored from the Trash.', 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

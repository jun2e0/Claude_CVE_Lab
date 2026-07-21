# Vulnerability Scan Report — `v-form` v3.2.33

- Generated: 2026-07-18 03:42:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b6d3e4611d741dffd6ce35db50e37305bd6a679a2dd4176d9c8cbe7e120d0b23`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟡 likely_true_positive_semgrep | 15 |
| 🔵 inconclusive_authgated | 8 |
| ⚪ needs_review | 7 |
| ⚫ likely_false_positive | 18 |

## Findings (candidates / confirmed)

### 🟠 XSS — `inc/admin/entries.php:785` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/inc/admin/entries.php
+++ b/inc/admin/entries.php
@@ -785 +785 @@
+                       // FIX: esc_html( $select_param )   /* or esc_attr / wp_kses_post depending on context */
                        href="admin.php?page=vform_entries&select=<?php echo $select_param; ?>&pages=<?php echo $current_page - 1; ?>"
```

### 🟠 XSS — `inc/admin/entries.php:793` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/inc/admin/entries.php
+++ b/inc/admin/entries.php
@@ -793 +793 @@
+                       // FIX: esc_html( $select_param )   /* or esc_attr / wp_kses_post depending on context */
                        href="admin.php?page=vform_entries&select=<?php echo $select_param; ?>&pages=<?php echo $i; ?>">
```

### 🟠 XSS — `inc/admin/entries.php:800` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/inc/admin/entries.php
+++ b/inc/admin/entries.php
@@ -800 +800 @@
+                       // FIX: esc_html( $select_param )   /* or esc_attr / wp_kses_post depending on context */
                        href="admin.php?page=vform_entries&select=<?php echo $select_param; ?>&pages=<?php echo $current_page + 1; ?>"
```

### 🟠 XSS — `inc/vformstructure.php:576` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/inc/vformstructure.php
+++ b/inc/vformstructure.php
@@ -576 +576 @@
+    // FIX: esc_html( $browser )   /* or esc_attr / wp_kses_post depending on context */
     <input type="hidden" name="browser" value="<?php echo esc_html_e($browser,'vform'); ?>">
```

### 🟡 SQLI — `inc/admin/show-analytics-dashboard.php:40` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/show-analytics-dashboard.php
+++ b/inc/admin/show-analytics-dashboard.php
@@ -40 +40 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_views )   /* never interpolate raw */
 $total_views = $wpdb->get_var("
```

### 🟡 SQLI — `inc/admin/show-analytics-dashboard.php:50` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/show-analytics-dashboard.php
+++ b/inc/admin/show-analytics-dashboard.php
@@ -50 +50 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_submissions )   /* never interpolate raw */
 $total_submissions = $wpdb->get_var("
```

### 🟡 SQLI — `inc/admin/show-analytics-dashboard.php:60` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/show-analytics-dashboard.php
+++ b/inc/admin/show-analytics-dashboard.php
@@ -60 +60 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_starts )   /* never interpolate raw */
 $total_starts = $wpdb->get_var("
```

### 🟡 SQLI — `inc/admin/show-analytics-dashboard.php:80` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/show-analytics-dashboard.php
+++ b/inc/admin/show-analytics-dashboard.php
@@ -80 +80 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $times )   /* never interpolate raw */
 $times = $wpdb->get_results("
```

### 🟡 XSS — `inc/admin/show-analytics-dashboard.php:420` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/show-analytics-dashboard.php
+++ b/inc/admin/show-analytics-dashboard.php
@@ -420 +420 @@
+// FIX: esc_html( $completion_rate )   /* or esc_attr / wp_kses_post depending on context */
 <div class="vfa-card-value"><?php echo $completion_rate; ?>%</div>
```

### 🟡 XSS — `inc/admin/show-analytics-dashboard.php:421` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/show-analytics-dashboard.php
+++ b/inc/admin/show-analytics-dashboard.php
@@ -421 +421 @@
+// FIX: esc_html( $completion_rate )   /* or esc_attr / wp_kses_post depending on context */
 <div class="vfa-bar-track"><div class="vfa-bar-fill" style="width:<?php echo min($completion_rate,100); ?>%"></div></div>
```

### 🟡 XSS — `inc/admin/show-analytics-dashboard.php:445` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/show-analytics-dashboard.php
+++ b/inc/admin/show-analytics-dashboard.php
@@ -445 +445 @@
+// FIX: esc_html( $bounce_rate )   /* or esc_attr / wp_kses_post depending on context */
 <div class="vfa-card-value"><?php echo $bounce_rate; ?>%</div>
```

### 🟡 XSS — `inc/admin/show-analytics-dashboard.php:446` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/show-analytics-dashboard.php
+++ b/inc/admin/show-analytics-dashboard.php
@@ -446 +446 @@
+// FIX: esc_html( $bounce_rate )   /* or esc_attr / wp_kses_post depending on context */
 <div class="vfa-bar-track"><div class="vfa-bar-fill" style="width:<?php echo min($bounce_rate,100); ?>%"></div></div>
```

### 🟡 SSRF — `inc/admin/templates/templates.php:304` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/templates/templates.php
+++ b/inc/admin/templates/templates.php
@@ -304 +304 @@
+// FIX: wp_http_validate_url( $tmpl_resp ) + host allowlist before the request
 $tmpl_resp = wp_remote_post(
```

### 🟡 SSRF — `inc/admin/templates/templates.php:474` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/templates/templates.php
+++ b/inc/admin/templates/templates.php
@@ -474 +474 @@
+// FIX: wp_http_validate_url( $single_resp ) + host allowlist before the request
 $single_resp = wp_remote_post(
```

### 🟡 SSRF — `vform.php:3581` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/vform.php
+++ b/vform.php
@@ -3581 +3581 @@
+// FIX: wp_http_validate_url( $api_resp ) + host allowlist before the request
 $api_resp = wp_remote_post(
```

### 🟡 SSRF — `vform.php:3686` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/vform.php
+++ b/vform.php
@@ -3686 +3686 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SSRF — `vform.php:4092` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/vform.php
+++ b/vform.php
@@ -4092 +4092 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get(VFORM_API_BASE."api/verify-key/?key=" . urlencode($key));
```

### 🟡 SSRF — `vform.php:4331` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/vform.php
+++ b/vform.php
@@ -4331 +4331 @@
+// FIX: wp_http_validate_url( $resp ) + host allowlist before the request
 $resp = wp_remote_post(VFORM_API_BASE . 'api/templates?page=' . $page . '&limit=' . $limit . '&category=' . urlencode($category), [
```

### 🟡 SSRF — `vform.php:4358` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/vform.php
+++ b/vform.php
@@ -4358 +4358 @@
+// FIX: wp_http_validate_url( $resp ) + host allowlist before the request
 $resp = wp_remote_post(VFORM_API_BASE . 'api/templates?id=' . $id, [
```

### 🔵 XSS — `inc/admin/entries.php:572` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin/entries.php
+++ b/inc/admin/entries.php
@@ -572 +572 @@
+            // FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
             window.location.href = "<?php echo admin_url('admin-post.php?action=export_csv2&id=' . $id . '&_wpnonce=' . wp_create_nonce('export_csv2_nonce')); ?>";
```

### 🔵 XSS — `inc/admin/form/builder.php:104` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/admin/form/builder.php
+++ b/inc/admin/form/builder.php
@@ -104 +104 @@
+                        // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
                         <a href="<?php echo 'admin.php?page=vform_entries&select=' . $_GET['id']; ?>" target="_blank" class="_builderFrameButton_5i7sb_1"><span class="_buttonText_5i7sb_143">Entries</span></a>
```

### 🔵 XSS — `inc/admin/form/builder.php:108` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/admin/form/builder.php
+++ b/inc/admin/form/builder.php
@@ -108 +108 @@
+                        // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
                         <a href="<?php echo site_url('/form-preview?id=' . $_GET['id']); ?>" target="_blank" class="_builderFrameButton_5i7sb_1"><span class="_buttonText_5i7sb_143">Preview</span></a>
```

### 🔵 XSS — `inc/admin/form/settings.php:236` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin/form/settings.php
+++ b/inc/admin/form/settings.php
@@ -236 +236 @@
+                          // FIX: esc_html( $host )   /* or esc_attr / wp_kses_post depending on context */
                           <input type="text" name="vf-smtp-host" value="<?php echo $host; ?>">
```

### 🔵 XSS — `inc/admin/form/settings.php:443` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin/form/settings.php
+++ b/inc/admin/form/settings.php
@@ -443 +443 @@
+                      // FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
                       <input type="hidden" name="vf_formid" value="<?php echo $id; ?>" id="vfromid">
```

### 🔵 XSS — `inc/admin/form/settings.php:1314` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/admin/form/settings.php
+++ b/inc/admin/form/settings.php
@@ -1314 +1314 @@
+                // FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" class="vformembed" id="vformembed" value="[vpsuform id=<?php echo $id; ?>]" readonly
```

### 🔵 SQLI — `vform.php:446` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/vform.php
+++ b/vform.php
@@ -446 +446 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $getid )   /* never interpolate raw */
         $getid = $wpdb->get_results( "SELECT * FROM {$wpdb->prefix}vform ORDER BY id DESC LIMIT 1", OBJECT );
```

### 🔵 LFI — `vform.php:3839` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/vform.php
+++ b/vform.php
@@ -3839 +3839 @@
+    // FIX: use an allowlist; validate_file($json_content) and restrict to a known base dir
     $json_content = file_get_contents($_FILES['vform_json_file']['tmp_name']);
```

### ⚪ XSS — `inc/admin/notification-bar.php:197` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/notification-bar.php
+++ b/inc/admin/notification-bar.php
@@ -197 +197 @@
+        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <li class="<?php echo ( isset($_GET['page']) && $_GET['page'] === 'vform' ) ? 'active' : ''; ?>">
```

### ⚪ XSS — `inc/admin/notification-bar.php:201` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/notification-bar.php
+++ b/inc/admin/notification-bar.php
@@ -201 +201 @@
+        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <li class="<?php echo ( isset($_GET['page']) && $_GET['page'] === 'vform_entries' ) ? 'active' : ''; ?>">
```

### ⚪ XSS — `inc/admin/notification-bar.php:214` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/notification-bar.php
+++ b/inc/admin/notification-bar.php
@@ -214 +214 @@
+        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <li  class="<?php echo ( isset($_GET['page']) && $_GET['page'] === 'vform_templates' ) ? 'active' : ''; ?>">
```

### ⚪ XSS — `inc/admin/notification-bar.php:218` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/notification-bar.php
+++ b/inc/admin/notification-bar.php
@@ -218 +218 @@
+        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <li  class="<?php echo ( isset($_GET['page']) && $_GET['page'] === 'vform_automations' ) ? 'active' : ''; ?>">
```

### ⚪ XSS — `inc/admin/notification-bar.php:222` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/notification-bar.php
+++ b/inc/admin/notification-bar.php
@@ -222 +222 @@
+         // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
          <li  class="<?php echo ( isset($_GET['page']) && $_GET['page'] === 'vform_addon' ) ? 'active' : ''; ?>">
```

### ⚪ SQLI — `vform.php:2781` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/vform.php
+++ b/vform.php
@@ -2781 +2781 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $logic_groups )   /* never interpolate raw */
     $logic_groups = $wpdb->get_results(
```

### ⚪ SQLI — `vform.php:2816` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/vform.php
+++ b/vform.php
@@ -2816 +2816 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $logic_groups )   /* never interpolate raw */
     $logic_groups = $wpdb->get_results(
```

## Cross-verified false positives

### ⚫ SQLI — `inc/admin/builder/form-elements.php:684` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/builder/form-elements.php
+++ b/inc/admin/builder/form-elements.php
@@ -684 +684 @@
+                    // FIX: $wpdb->prepare( "... WHERE col = %s", $vfsec )   /* never interpolate raw */
                     $vfsec = $wpdb->get_results($wpdb->prepare($query, $id), OBJECT);
```

### ⚫ XSS — `inc/admin/editmode.php:227` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/editmode.php
+++ b/inc/admin/editmode.php
@@ -227 +227 @@
+          // FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
           <input type="hidden" name="editid" value="<?php echo esc_html($id); ?>" >
```

### ⚫ SQLI — `inc/admin/form/settings.php:1378` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/form/settings.php
+++ b/inc/admin/form/settings.php
@@ -1378 +1378 @@
+      // FIX: $wpdb->prepare( "... WHERE col = %s", $vfsec )   /* never interpolate raw */
       $vfsec = $wpdb->get_results($wpdb->prepare($query, $id), OBJECT);
```

### ⚫ SQLI — `inc/admin/form/settings.php:1593` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/form/settings.php
+++ b/inc/admin/form/settings.php
@@ -1593 +1593 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $vfsec )   /* never interpolate raw */
                 $vfsec = $wpdb->get_results($wpdb->prepare($query, $id), OBJECT);
```

### ⚫ SQLI — `inc/admin/form/settings.php:1662` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/form/settings.php
+++ b/inc/admin/form/settings.php
@@ -1662 +1662 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $vfsec )   /* never interpolate raw */
                 $vfsec = $wpdb->get_results($wpdb->prepare($query, $id), OBJECT);
```

### ⚫ XSS — `inc/admin/maindashboard.php:920` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/maindashboard.php
+++ b/inc/admin/maindashboard.php
@@ -920 +920 @@
+                // FIX: esc_html( $_GET['limit'] )   /* or esc_attr / wp_kses_post depending on context */
                 <?php echo isset($_GET['limit']) && is_numeric($_GET['limit']) ? intval($_GET['limit']) : 25; ?>
```

### ⚫ XSS — `inc/admin/show-analytics-dashboard.php:358` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/show-analytics-dashboard.php
+++ b/inc/admin/show-analytics-dashboard.php
@@ -358 +358 @@
+            // FIX: esc_html( $start_date )   /* or esc_attr / wp_kses_post depending on context */
             <input type="date" id="vfa_start_date" value="<?php echo esc_attr($start_date); ?>">
```

### ⚫ XSS — `inc/admin/show-analytics-dashboard.php:360` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/show-analytics-dashboard.php
+++ b/inc/admin/show-analytics-dashboard.php
@@ -360 +360 @@
+            // FIX: esc_html( $end_date )   /* or esc_attr / wp_kses_post depending on context */
             <input type="date" id="vfa_end_date" value="<?php echo esc_attr($end_date); ?>">
```

### ⚫ SQLI — `inc/admin/show-entries.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/show-entries.php
+++ b/inc/admin/show-entries.php
@@ -27 +27 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $fetfrm )   /* never interpolate raw */
     $fetfrm = $wpdb->get_results($wpdb->prepare($query, $id), OBJECT);
```

### ⚫ XSS — `inc/admin/show-entries.php:525` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/show-entries.php
+++ b/inc/admin/show-entries.php
@@ -525 +525 @@
+    // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
     window.location.href = "<?php echo admin_url('admin-post.php?action=export_csv&id=' . intval($_GET['id']) . '&_wpnonce=' . wp_create_nonce('export_csv_nonce')); ?>";
```

### ⚫ SQLI — `vform.php:187` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/vform.php
+++ b/vform.php
@@ -187 +187 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $fetfrm )   /* never interpolate raw */
         $fetfrm = $wpdb->get_results($wpdb->prepare($query, $getid), OBJECT);
```

### ⚫ SQLI — `vform.php:505` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/vform.php
+++ b/vform.php
@@ -505 +505 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $getid )   /* never interpolate raw */
         $getid = $wpdb->get_results($wpdb->prepare($query, $id), OBJECT);
```

### ⚫ XSS — `vform.php:1735` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/vform.php
+++ b/vform.php
@@ -1735 +1735 @@
+        // FIX: esc_html( $subject )   /* or esc_attr / wp_kses_post depending on context */
         echo json_encode(array("status"=>1,"message"=>"Data inserted successful",'type'=>$subject,'msg'=>$message));
```

### ⚫ XSS — `vform.php:1774` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/vform.php
+++ b/vform.php
@@ -1774 +1774 @@
+        // FIX: esc_html( $subject )   /* or esc_attr / wp_kses_post depending on context */
         echo json_encode(array("status"=>1,"message"=>"Data inserted successful brevo",'type'=>$subject,'msg'=>$message));
```

### ⚫ SQLI — `vform.php:1907` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/vform.php
+++ b/vform.php
@@ -1907 +1907 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
             $result = $wpdb->query($wpdb->prepare($query, $ids));
```

### ⚫ XSS — `vform.php:2926` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/vform.php
+++ b/vform.php
@@ -2926 +2926 @@
+        // FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
         echo json_encode(array("status"=>1,"message"=>"Data inserted successful",'message'=>$message));
```

### ⚫ XSS — `vform.php:3935` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/vform.php
+++ b/vform.php
@@ -3935 +3935 @@
+                // FIX: esc_html( $to_email )   /* or esc_attr / wp_kses_post depending on context */
                 echo json_encode(array("status"=>1,"message"=>'✅ Connection successful. Test email sent to: ' . $to_email));
```

### ⚫ SQLI — `vform.php:4154` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/vform.php
+++ b/vform.php
@@ -4154 +4154 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
             $result = $wpdb->query($wpdb->prepare($query, $ids));
```

---

```
======================================
Round Summary

Target:          v-form
Version:         3.2.33
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      34  FalsePositives(x-verified): 18
Root Cause:      href="admin.php?page=vform_entries&select=<?php echo $select_param; ?>&pages=<?p
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```

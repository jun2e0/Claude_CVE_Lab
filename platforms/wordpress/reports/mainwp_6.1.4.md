# Vulnerability Scan Report — `mainwp` v6.1.4

- Generated: 2026-07-23 05:14:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a3bb796c654cde75efc6cfd89c7b3e067eba4976fc6acc591f8104491f0ed9f3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 8 |
| 🟢 likely_true_positive_dataflow | 25 |
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 12 |
| ⚫ likely_false_positive | 101 |

## Findings (candidates / confirmed)

### 🟠 LFI — `class/class-mainwp-file-uploader-handle.php:51` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-file-uploader-handle.php
+++ b/class/class-mainwp-file-uploader-handle.php
@@ -51 +51 @@
+        // FIX: use an allowlist; validate_file($str) and restrict to a known base dir
         $str = file_get_contents( $tmp_name );
```

### 🟠 XSS — `class/class-mainwp-manage-sites-list-table.php:603` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-manage-sites-list-table.php
+++ b/class/class-mainwp-manage-sites-list-table.php
@@ -603 +603 @@
+                    // FIX: esc_html( $is_not )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" value="<?php echo $is_not ? 'yes' : ''; ?>">
```

### 🟠 XSS — `pages/page-mainwp-manage-screenshots.php:99` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-manage-screenshots.php
+++ b/pages/page-mainwp-manage-screenshots.php
@@ -99 +99 @@
+                            // FIX: esc_html( $is_not )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="hidden" value="<?php echo $is_not ? 'yes' : ''; ?>">
```

### 🟠 XSS — `pages/page-mainwp-manage-sites.php:2308` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-manage-sites.php
+++ b/pages/page-mainwp-manage-sites.php
@@ -2308 +2308 @@
+                    // FIX: esc_html( $is_page_setup )   /* or esc_attr / wp_kses_post depending on context */
                     <div class="<?php echo $is_page_setup ? 'four' : 'two'; ?> wide column" >
```

### 🟠 XSS — `pages/page-mainwp-manage-sites.php:2311` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-manage-sites.php
+++ b/pages/page-mainwp-manage-sites.php
@@ -2311 +2311 @@
+                    // FIX: esc_html( $is_page_setup )   /* or esc_attr / wp_kses_post depending on context */
                     <div class="<?php echo $is_page_setup ? 'four' : 'two'; ?> wide column">
```

### 🟠 XSS — `pages/page-mainwp-manage-sites.php:2314` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-manage-sites.php
+++ b/pages/page-mainwp-manage-sites.php
@@ -2314 +2314 @@
+                    // FIX: esc_html( $is_page_setup )   /* or esc_attr / wp_kses_post depending on context */
                     <div class="<?php echo $is_page_setup ? 'four' : 'two'; ?> wide column">
```

### 🟠 XSS — `pages/page-mainwp-manage-sites.php:2317` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-manage-sites.php
+++ b/pages/page-mainwp-manage-sites.php
@@ -2317 +2317 @@
+                    // FIX: esc_html( $is_page_setup )   /* or esc_attr / wp_kses_post depending on context */
                     <div class="<?php echo $is_page_setup ? 'three' : 'two'; ?> wide column">
```

### 🟠 XSS — `pages/page-mainwp-site-open.php:203` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $location/$params)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-site-open.php
+++ b/pages/page-mainwp-site-open.php
@@ -203 +203 @@
+            // FIX: esc_html( $open_download )   /* or esc_attr / wp_kses_post depending on context */
             <div class="ui active page dimmer <?php echo $open_download || $close_window ? 'open-site-close-window' : ''; ?>"  style="margin: 0 !important;">
```

### 🟢 PATH_TRAVERSAL — `class/class-mainwp-file-uploader-handle.php:53` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-file-uploader-handle.php
+++ b/class/class-mainwp-file-uploader-handle.php
@@ -53 +53 @@
+// FIX: sanitize_file_name( basename( $moved ) ) + base-dir containment check
 $moved = file_put_contents( $path, $str, FILE_APPEND );
```

### 🟢 XSS — `class/class-mainwp-notification-settings.php:192` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-notification-settings.php
+++ b/class/class-mainwp-notification-settings.php
@@ -192 +192 @@
+// FIX: esc_html( $options['disable'] )   /* or esc_attr / wp_kses_post depending on context */
 <td><?php echo ( ! $options['disable'] ) ? '<span data-tooltip="Enabled." data-position="right center" data-inverted=""><i class="circular green check inverted icon"></i></span>' : '<span data-tooltip="Disabled." data-position="right center" data-inverted=""><i class="circular x icon inverted disabled"></i></span>'; ?></td>
```

### 🟢 SSRF — `modules/api-backups/classes/class-api-backups-3rd-party.php:2141` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `curl_exec`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $url)]: taint reaches curl_exec

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -2141 +2141 @@
+// FIX: wp_http_validate_url( $resp ) + host allowlist before the request
 $resp = curl_exec( $curl );
```

### 🟢 XSS — `modules/api-backups/classes/class-api-backups-utility.php:190` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $message)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-utility.php
+++ b/modules/api-backups/classes/class-api-backups-utility.php
@@ -190 +190 @@
+// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 $message = print_r( $message, true ); //phpcs:ignore
```

### 🟢 RCE — `modules/logs/classes/class-log-filter-input.php:113` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $var_value)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/modules/logs/classes/class-log-filter-input.php
+++ b/modules/logs/classes/class-log-filter-input.php
@@ -113 +113 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 $result          = call_user_func( $filter_callback, $var_value );
```

### 🟢 XSS — `pages/page-mainwp-manage-backups.php:1120` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-manage-backups.php
+++ b/pages/page-mainwp-manage-backups.php
@@ -1120 +1120 @@
+// FIX: esc_html( $maximumFileDescriptorsAuto )   /* or esc_attr / wp_kses_post depending on context */
 <input type="checkbox" class="settings-field-value-change-handler" name="mainwp_maximumFileDescriptorsAuto" id="mainwp_maximumFileDescriptorsAuto" value="1" <?php echo $maximumFileDescriptorsAuto ? 'checked="checked"' : ''; ?>/>
```

### 🟢 XSS — `pages/page-mainwp-manage-backups.php:1154` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-manage-backups.php
+++ b/pages/page-mainwp-manage-backups.php
@@ -1154 +1154 @@
+// FIX: esc_html( $loadFilesBeforeZip )   /* or esc_attr / wp_kses_post depending on context */
 <input type="checkbox" class="settings-field-value-change-handler" inverted-value="1" name="mainwp_options_loadFilesBeforeZip" id="mainwp_options_loadFilesBeforeZip" value="1" <?php echo $loadFilesBeforeZip ? 'checked="checked"' : ''; ?>/>
```

### 🟢 XSS — `pages/page-mainwp-manage-backups.php:1166` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-manage-backups.php
+++ b/pages/page-mainwp-manage-backups.php
@@ -1166 +1166 @@
+// FIX: esc_html( $notificationOnBackupFail )   /* or esc_attr / wp_kses_post depending on context */
 <input type="checkbox" class="settings-field-value-change-handler" inverted-value="1" name="mainwp_options_notificationOnBackupFail" id="mainwp_options_notificationOnBackupFail" value="1" <?php echo $notificationOnBackupFail ? 'checked="checked"' : ''; ?>/>
```

### 🟢 XSS — `pages/page-mainwp-manage-backups.php:1177` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-manage-backups.php
+++ b/pages/page-mainwp-manage-backups.php
@@ -1177 +1177 @@
+// FIX: esc_html( $notificationOnBackupStart )   /* or esc_attr / wp_kses_post depending on context */
 <input type="checkbox" class="settings-field-value-change-handler" inverted-value="1" name="mainwp_options_notificationOnBackupStart"  id="mainwp_options_notificationOnBackupStart" value="1" <?php echo $notificationOnBackupStart ? 'checked="checked"' : ''; ?>/>
```

### 🟢 XSS — `pages/page-mainwp-manage-backups.php:1189` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-manage-backups.php
+++ b/pages/page-mainwp-manage-backups.php
@@ -1189 +1189 @@
+// FIX: esc_html( $chunkedBackupTasks )   /* or esc_attr / wp_kses_post depending on context */
 <input type="checkbox" class="settings-field-value-change-handler" inverted-value="1" name="mainwp_options_chunkedBackupTasks"  id="mainwp_options_chunkedBackupTasks" value="1" <?php echo $chunkedBackupTasks ? 'checked="checked"' : ''; ?>/>
```

### 🟢 XSS — `pages/page-mainwp-post.php:2401` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-post.php
+++ b/pages/page-mainwp-post.php
@@ -2401 +2401 @@
+// FIX: esc_html( $post_only )   /* or esc_attr / wp_kses_post depending on context */
 <input type="checkbox" name="post_only_existing" id="post_only_existing" value="1" <?php echo $post_only ? 'checked' : ''; ?>>
```

### 🟢 XSS — `pages/page-mainwp-post.php:2487` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-post.php
+++ b/pages/page-mainwp-post.php
@@ -2487 +2487 @@
+// FIX: esc_html( $post_only )   /* or esc_attr / wp_kses_post depending on context */
 <input type="checkbox" name="post_only_existing" id="post_only_existing" value="1" <?php echo $post_only ? 'checked' : ''; ?>>
```

### 🟢 XSS — `pages/page-mainwp-rest-api-page.php:1481` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $item)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-rest-api-page.php
+++ b/pages/page-mainwp-rest-api-page.php
@@ -1481 +1481 @@
+// FIX: esc_html( $item )   /* or esc_attr / wp_kses_post depending on context */
 class="ui grid field settings-field-indicator-wrapper <?php echo $item ? 'settings-field-indicator-edit-api-keys' : ''; ?>">
```

### 🟢 XSS — `pages/page-mainwp-rest-api-page.php:1499` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $item)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-rest-api-page.php
+++ b/pages/page-mainwp-rest-api-page.php
@@ -1499 +1499 @@
+// FIX: esc_html( $item )   /* or esc_attr / wp_kses_post depending on context */
 class="ui grid field settings-field-indicator-wrapper <?php echo $item ? 'settings-field-indicator-edit-api-keys' : ''; ?>">
```

### 🟢 XSS — `pages/page-mainwp-rest-api-page.php:1514` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $item)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-rest-api-page.php
+++ b/pages/page-mainwp-rest-api-page.php
@@ -1514 +1514 @@
+// FIX: esc_html( $item )   /* or esc_attr / wp_kses_post depending on context */
 class="ui grid field settings-field-indicator-wrapper <?php echo $item ? 'settings-field-indicator-edit-api-keys' : ''; ?>">
```

### 🟢 XSS — `pages/page-mainwp-rest-api-page.php:1530` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $item)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-rest-api-page.php
+++ b/pages/page-mainwp-rest-api-page.php
@@ -1530 +1530 @@
+// FIX: esc_html( $item )   /* or esc_attr / wp_kses_post depending on context */
 <div class="ui grid field settings-field-indicator-wrapper <?php echo $item ? 'settings-field-indicator-edit-api-keys' : ''; ?>"
```

### 🟢 XSS — `pages/page-mainwp-rest-api-page.php:1602` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $item/$keyid)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-rest-api-page.php
+++ b/pages/page-mainwp-rest-api-page.php
@@ -1602 +1602 @@
+// FIX: esc_html( $item )   /* or esc_attr / wp_kses_post depending on context */
 class="ui grid field settings-field-indicator-wrapper <?php echo $item ? 'settings-field-indicator-edit-api-keys' : ''; ?>">
```

### 🟢 XSS — `pages/page-mainwp-rest-api-page.php:1620` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $item/$keyid)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-rest-api-page.php
+++ b/pages/page-mainwp-rest-api-page.php
@@ -1620 +1620 @@
+// FIX: esc_html( $item )   /* or esc_attr / wp_kses_post depending on context */
 class="ui grid field settings-field-indicator-wrapper <?php echo $item ? 'settings-field-indicator-edit-api-keys' : ''; ?>">
```

### 🟢 XSS — `pages/page-mainwp-rest-api-page.php:1635` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $item/$keyid)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-rest-api-page.php
+++ b/pages/page-mainwp-rest-api-page.php
@@ -1635 +1635 @@
+// FIX: esc_html( $item )   /* or esc_attr / wp_kses_post depending on context */
 class="ui grid field settings-field-indicator-wrapper <?php echo $item ? 'settings-field-indicator-edit-api-keys' : ''; ?>">
```

### 🟢 XSS — `pages/page-mainwp-rest-api-page.php:1651` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $item/$keyid)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-rest-api-page.php
+++ b/pages/page-mainwp-rest-api-page.php
@@ -1651 +1651 @@
+// FIX: esc_html( $item )   /* or esc_attr / wp_kses_post depending on context */
 <div class="ui grid field settings-field-indicator-wrapper <?php echo $item ? 'settings-field-indicator-edit-api-keys' : ''; ?>"
```

### 🟢 XSS — `pages/page-mainwp-settings-indicator.php:59` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $visible)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-settings-indicator.php
+++ b/pages/page-mainwp-settings-indicator.php
@@ -59 +59 @@
+// FIX: esc_html( $indi_type )   /* or esc_attr / wp_kses_post depending on context */
 echo static::get_indicator( $indi_type, $wrapper_cls, $visible );  //phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟢 XSS — `pages/page-mainwp-settings-indicator.php:99` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $current_value)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-settings-indicator.php
+++ b/pages/page-mainwp-settings-indicator.php
@@ -99 +99 @@
+// FIX: esc_html( $indi )   /* or esc_attr / wp_kses_post depending on context */
 echo $indi; //phpcs:ignore -- ok.
```

### 🟢 XSS — `pages/page-mainwp-settings-indicator.php:122` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $current_value)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-settings-indicator.php
+++ b/pages/page-mainwp-settings-indicator.php
@@ -122 +122 @@
+// FIX: esc_html( $indi )   /* or esc_attr / wp_kses_post depending on context */
 echo $indi; //phpcs:ignore -- ok.
```

### 🟢 XSS — `pages/page-mainwp-setup-wizard.php:1224` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-setup-wizard.php
+++ b/pages/page-mainwp-setup-wizard.php
@@ -1224 +1224 @@
+// FIX: esc_html( $disableSitesHealthMonitoring )   /* or esc_attr / wp_kses_post depending on context */
 <div class="field settings-field-indicator-wrapper" default-indi-value="80" <?php echo $disableSitesHealthMonitoring ? 'style="display:none"' : ''; ?> hide-element="health-monitoring">
```

### 🟢 XSS — `pages/page-mainwp-site-open.php:216` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $location/$params)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-site-open.php
+++ b/pages/page-mainwp-site-open.php
@@ -216 +216 @@
+// FIX: esc_html( $action )   /* or esc_attr / wp_kses_post depending on context */
 <form method="POST" action="<?php echo $action; // phpcs:ignore WordPress.Security.EscapeOutput ?>" id="redirectForm">
```

### 🔵 XSS — `pages/page-mainwp-password-policy-settings.php:532` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-password-policy-settings.php
+++ b/pages/page-mainwp-password-policy-settings.php
@@ -532 +532 @@
+                // FIX: esc_html( $overwrite_enabled )   /* or esc_attr / wp_kses_post depending on context */
                 <div id="individual-settings-fields" style="<?php echo $overwrite_enabled ? '' : 'display:none;'; ?>">
```

### 🔵 XSS — `pages/page-mainwp-password-policy-settings.php:590` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-password-policy-settings.php
+++ b/pages/page-mainwp-password-policy-settings.php
@@ -590 +590 @@
+                // FIX: esc_html( $overwrite_enabled )   /* or esc_attr / wp_kses_post depending on context */
                 <button type="button" id="save-individual-password-policy" class="ui green big button" style="<?php echo $overwrite_enabled ? '' : 'display:none;'; ?>">
```

### ⚪ XSS — `class/class-mainwp-uptime-monitoring-edit.php:373` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -373 +373 @@
+            // FIX: esc_html( $individual )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="mainwp_edit_monitor_individual_settings" value="<?php echo $individual ? 1 : 0; ?>" />
```

### ⚪ XSS — `class/class-mainwp-uptime-monitoring-edit.php:435` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -435 +435 @@
+            // FIX: esc_html( $individual )   /* or esc_attr / wp_kses_post depending on context */
             <div class="ui grid field settings-field-indicator-wrapper settings-field-indicator-monitor-general" default-indi-value="<?php echo $individual ? -1 : 0; ?>">
```

### ⚪ XSS — `class/class-mainwp-uptime-monitoring-edit.php:456` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -456 +456 @@
+                    // FIX: esc_html( $individual )   /* or esc_attr / wp_kses_post depending on context */
                     <div class="ten wide column ui toggle checkbox mainwp-checkbox-showhide-elements" hide-parent="uptime-monitoring" <?php echo ! $individual ? 'fire-event-parent="on-showhide-up-http-codes-element"' : ''; ?>>
```

### ⚪ XSS — `class/class-mainwp-uptime-monitoring-edit.php:464` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -464 +464 @@
+            // FIX: esc_html( $individual )   /* or esc_attr / wp_kses_post depending on context */
             <div class="ui grid field settings-field-indicator-wrapper settings-field-indicator-monitor-general" default-indi-value="<?php echo $individual ? 'useglobal' : 'http'; ?>" <?php echo $disableGeneralSitesMonitoring ? 'style="display:none"' : ''; ?> hide-element="uptime-monitoring">
```

### ⚪ XSS — `class/class-mainwp-uptime-monitoring-edit.php:487` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -487 +487 @@
+            // FIX: esc_html( $individual )   /* or esc_attr / wp_kses_post depending on context */
             <div class="ui grid field settings-field-indicator-wrapper settings-field-indicator-monitor-general" id="mainwp_edit_monitor_method_wrapper" default-indi-value="<?php echo $individual ? 'useglobal' : 'get'; ?>" <?php echo $disableGeneralSitesMonitoring || $disabled_methods_individual ? 'style="display:none"' : ''; ?> hide-element="uptime-monitoring">
```

### ⚪ XSS — `class/class-mainwp-uptime-monitoring-edit.php:508` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -508 +508 @@
+            // FIX: esc_html( $mo_settings['type'] )   /* or esc_attr / wp_kses_post depending on context */
             <div class="ui grid field settings-field-indicator-wrapper settings-field-indicator-monitor-general" default-indi-value="0"  <?php echo 'keyword' !== $mo_settings['type'] || $disableGeneralSitesMonitoring ? $hide_style : ''; //phpcs:ignore -- ok. ?> hide-element="monitor-type" <?php echo !$individual && 'keyword' === $mo_settings['type'] ? 'hide-sub-element="uptime-monitoring"' : ''; // to show/hide when enable/disable monitoring in global settings; ?>>
```

### ⚪ XSS — `class/class-mainwp-uptime-monitoring-edit.php:520` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -520 +520 @@
+            // FIX: esc_html( $individual )   /* or esc_attr / wp_kses_post depending on context */
             <div class="ui grid field settings-field-indicator-wrapper settings-field-indicator-monitor-general" default-indi-value="<?php echo $individual ? -1 : 60; ?>" <?php echo $disableGeneralSitesMonitoring ? 'style="display:none"' : ''; ?> hide-element="uptime-monitoring">
```

### ⚪ XSS — `class/class-mainwp-uptime-monitoring-edit.php:532` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -532 +532 @@
+            // FIX: esc_html( $individual )   /* or esc_attr / wp_kses_post depending on context */
             <div class="ui grid field settings-field-indicator-wrapper settings-field-indicator-monitor-general" default-indi-value="<?php echo $individual ? -1 : 60; ?>" <?php echo $disableGeneralSitesMonitoring ? 'style="display:none"' : ''; ?> hide-element="uptime-monitoring">
```

### ⚪ XSS — `class/class-mainwp-uptime-monitoring-edit.php:544` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -544 +544 @@
+            // FIX: esc_html( $individual )   /* or esc_attr / wp_kses_post depending on context */
             <div class="ui grid field settings-field-indicator-wrapper settings-field-indicator-monitor-general" default-indi-value="<?php echo $individual ? -1 : 1; ?>" <?php echo $disableGeneralSitesMonitoring ? 'style="display:none"' : ''; ?> hide-element="uptime-monitoring">
```

### ⚪ SQLI — `includes/rest-api/controller/version2/class-mainwp-rest-users-controller.php:714` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/rest-api/controller/version2/class-mainwp-rest-users-controller.php
+++ b/includes/rest-api/controller/version2/class-mainwp-rest-users-controller.php
@@ -714 +714 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $websites )   /* never interpolate raw */
                 $websites = $this->db->query( $this->db->get_sql_websites_by_group_id( $group->id ) );
```

### ⚪ XSS — `modules/api-backups/classes/class-api-backups-settings.php:1166` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-settings.php
+++ b/modules/api-backups/classes/class-api-backups-settings.php
@@ -1166 +1166 @@
+                        // FIX: esc_html( $mainwp_enable_wp_toolkit )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="checkbox" name="mainwp_enable_wp_toolkit" id="mainwp_enable_wp_toolkit" <?php echo 'on' === $mainwp_enable_wp_toolkit ? 'checked="true"' : 'off'; ?> />
```

### ⚪ XSS — `pages/page-mainwp-page.php:1196` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-page.php
+++ b/pages/page-mainwp-page.php
@@ -1196 +1196 @@
+                        // FIX: esc_html( $page['status'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input class="allowedBulkActions" type="hidden" name="allowedBulkActions" value="|get_edit|trash|delete|<?php echo 'trash' === $page['status'] ? 'restore|' : ''; ?><?php echo 'future' === $page['status'] || 'draft' === $page['status'] ? 'publish|' : ''; ?>" />
```

## Cross-verified false positives

### ⚫ LFI — `class/class-mainwp-qq2-uploaded-file-xhr.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-qq2-uploaded-file-xhr.php
+++ b/class/class-mainwp-qq2-uploaded-file-xhr.php
@@ -39 +39 @@
+        // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
         $input    = fopen( 'php://input', 'r' );
```

### ⚫ XSS — `class/class-mainwp-extensions-view.php:1013` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-extensions-view.php
+++ b/class/class-mainwp-extensions-view.php
@@ -1013 +1013 @@
+            // FIX: esc_html( $install_ext_slug )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" id="extension_install_ext_slug" value="<?php echo esc_attr( $install_ext_slug ); ?>">
```

### ⚫ XSS — `class/class-mainwp-post-plugin-theme-handler.php:720` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-post-plugin-theme-handler.php
+++ b/class/class-mainwp-post-plugin-theme-handler.php
@@ -720 +720 @@
+        // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
         die( wp_json_encode( array( 'result' => MainWP_Updates_Handler::unignore_global_plugins_themes( $type, $slug, $ver ) ) ) );
```

### ⚫ XSS — `class/class-mainwp-post-plugin-theme-handler.php:743` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-post-plugin-theme-handler.php
+++ b/class/class-mainwp-post-plugin-theme-handler.php
@@ -743 +743 @@
+        // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
         die( wp_json_encode( array( 'result' => MainWP_Updates_Handler::unignore_abandoned_plugin_theme( $type, $slug, $id ) ) ) ); // ok.
```

### ⚫ XSS — `class/class-mainwp-post-plugin-theme-handler.php:764` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-post-plugin-theme-handler.php
+++ b/class/class-mainwp-post-plugin-theme-handler.php
@@ -764 +764 @@
+        // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
         die( wp_json_encode( array( 'result' => MainWP_Updates_Handler::unignore_abandoned_plugins_themes( $type, $slug ) ) ) );
```

### ⚫ XSS — `class/class-mainwp-post-plugin-theme-handler.php:786` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-post-plugin-theme-handler.php
+++ b/class/class-mainwp-post-plugin-theme-handler.php
@@ -786 +786 @@
+        // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
         die( wp_json_encode( array( 'result' => MainWP_Updates_Handler::dismiss_plugin_theme( $type, $slug, $name, $id ) ) ) );
```

### ⚫ XSS — `class/class-mainwp-post-plugin-theme-handler.php:813` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-post-plugin-theme-handler.php
+++ b/class/class-mainwp-post-plugin-theme-handler.php
@@ -813 +813 @@
+        // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
         die( wp_json_encode( array( 'result' => MainWP_Updates_Handler::dismiss_plugins_themes( $type, $slug, $name ) ) ) );
```

### ⚫ XSS — `class/class-mainwp-post-plugin-theme-handler.php:836` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-post-plugin-theme-handler.php
+++ b/class/class-mainwp-post-plugin-theme-handler.php
@@ -836 +836 @@
+        // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
         die( wp_json_encode( array( 'result' => MainWP_Updates_Handler::unignore_plugin_theme( $type, $slug, $id, $ver ) ) ) );
```

### ⚫ XSS — `class/class-mainwp-post-plugin-theme-handler.php:864` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-post-plugin-theme-handler.php
+++ b/class/class-mainwp-post-plugin-theme-handler.php
@@ -864 +864 @@
+        // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
         die( wp_json_encode( array( 'result' => MainWP_Updates_Handler::ignore_plugins_themes( $type, $slug, $name, $ver ) ) ) );
```

### ⚫ XSS — `class/class-mainwp-post-plugin-theme-handler.php:990` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-post-plugin-theme-handler.php
+++ b/class/class-mainwp-post-plugin-theme-handler.php
@@ -990 +990 @@
+        // FIX: esc_html( $slug )   /* or esc_attr / wp_kses_post depending on context */
         die( wp_json_encode( array( 'result' => MainWP_Updates_Handler::unignore_global_cores( $slug, $ver ) ) ) );
```

### ⚫ XSS — `class/class-mainwp-uptime-monitoring-edit.php:372` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -372 +372 @@
+            // FIX: esc_html( $mo_settings['monitor_id'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="mainwp_edit_monitor_id" id="mainwp_edit_monitor_id" value="<?php echo ! empty( $mo_settings['monitor_id'] ) ? intval( $mo_settings['monitor_id'] ) : 0; ?>" />
```

### ⚫ XSS — `class/class-mainwp-uptime-monitoring-edit.php:386` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -386 +386 @@
+                        // FIX: esc_html( $site_id )   /* or esc_attr / wp_kses_post depending on context */
                         <a class="" href="admin.php?page=managesites&id=<?php echo intval( $site_id ); ?>&monitor_wpid=<?php echo intval( $site_id ); ?>"><?php echo esc_html( $mo_settings['url'] ); ?></a>
```

### ⚫ XSS — `class/class-mainwp-uptime-monitoring-edit.php:399` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -399 +399 @@
+                                // FIX: esc_html( $mo_settings['suburl'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="text" class="settings-field-value-change-handler" id="mainwp_edit_monitor_sub_url" name="mainwp_edit_monitor_sub_url" value="<?php echo ! empty( $mo_settings['suburl'] ) ? esc_html( $mo_settings['suburl'] ) : ''; ?>"/>
```

### ⚫ XSS — `class/class-mainwp-uptime-monitoring-edit.php:413` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -413 +413 @@
+                // FIX: esc_html( $individual )   /* or esc_attr / wp_kses_post depending on context */
                 <div class="ten wide column ui toggle checkbox mainwp-checkbox-showhide-elements" hide-parent="http-respon-check"  <?php echo ! $individual ? 'fire-event-parent="on-showhide-up-http-codes-element"' : ''; ?> data-tooltip="<?php esc_attr_e( 'Enable if you want your MainWP Dashboard to check child site header response after updates.', 'mainwp' ); ?>" data-inverted="" data-position="right center">
```

### ⚫ XSS — `class/class-mainwp-uptime-monitoring-edit.php:447` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -447 +447 @@
+                            // FIX: esc_html( $mo_settings['active'] )   /* or esc_attr / wp_kses_post depending on context */
                             <option value="-1" <?php echo -1 === (int) $mo_settings['active'] ? 'selected' : ''; ?>><?php esc_html_e( 'Use global setting', 'mainwp' ); ?></option>
```

### ⚫ XSS — `class/class-mainwp-uptime-monitoring-edit.php:448` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -448 +448 @@
+                            // FIX: esc_html( $mo_settings['active'] )   /* or esc_attr / wp_kses_post depending on context */
                             <option value="1" <?php echo 1 === (int) $mo_settings['active'] ? 'selected' : ''; ?>><?php esc_html_e( 'Enable', 'mainwp' ); ?></option>
```

### ⚫ XSS — `class/class-mainwp-uptime-monitoring-edit.php:449` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -449 +449 @@
+                            // FIX: esc_html( $mo_settings['active'] )   /* or esc_attr / wp_kses_post depending on context */
                             <option value="0" <?php echo 0 === (int) $mo_settings['active'] ? 'selected' : ''; ?>><?php esc_html_e( 'Disable', 'mainwp' ); ?></option>
```

### ⚫ XSS — `class/class-mainwp-uptime-monitoring-edit.php:457` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -457 +457 @@
+                    // FIX: esc_html( $el_id_act_1 )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="checkbox" value="1" class="settings-field-value-change-handler" name="mainwp_edit_monitor_active" id="<?php echo esc_attr( $el_id_act_1 ); ?>" <?php echo 1 === (int) $mo_settings['active'] ? 'checked="true"' : ''; ?>/>
```

### ⚫ XSS — `class/class-mainwp-uptime-monitoring-edit.php:476` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -476 +476 @@
+                        // FIX: esc_html( $mo_settings['type'] )   /* or esc_attr / wp_kses_post depending on context */
                         <option value="useglobal" <?php echo 'useglobal' === $mo_settings['type'] ? 'selected' : ''; ?>><?php esc_html_e( 'Use global setting', 'mainwp' ); ?></option>
```

### ⚫ XSS — `class/class-mainwp-uptime-monitoring-edit.php:480` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -480 +480 @@
+                        // FIX: esc_html( $mo_settings['type'] )   /* or esc_attr / wp_kses_post depending on context */
                         <option value="http" <?php echo 'http' === $mo_settings['type'] ? 'selected' : ''; ?>><?php esc_html_e( 'HTTP(s)', 'mainwp' ); ?></option>
```

### ⚫ XSS — `class/class-mainwp-uptime-monitoring-edit.php:481` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -481 +481 @@
+                        // FIX: esc_html( $mo_settings['type'] )   /* or esc_attr / wp_kses_post depending on context */
                         <option value="ping" <?php echo 'ping' === $mo_settings['type'] ? 'selected' : ''; ?>><?php esc_html_e( 'Ping', 'mainwp' ); ?></option>
```

### ⚫ XSS — `class/class-mainwp-uptime-monitoring-edit.php:482` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -482 +482 @@
+                        // FIX: esc_html( $mo_settings['type'] )   /* or esc_attr / wp_kses_post depending on context */
                         <option value="keyword" <?php echo 'keyword' === $mo_settings['type'] ? 'selected' : ''; ?>><?php esc_html_e( 'Keyword Monitoring', 'mainwp' ); ?></option>
```

### ⚫ XSS — `class/class-mainwp-uptime-monitoring-edit.php:500` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -500 +500 @@
+                        // FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
                         <option value="<?php echo esc_attr( $val ); ?>" <?php echo $val === $mo_settings['method'] ? 'selected' : ''; ?>><?php echo esc_html( $name ); ?></option>
```

### ⚫ XSS — `class/class-mainwp-uptime-monitoring-edit.php:516` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -516 +516 @@
+                    // FIX: esc_html( $mo_settings['keyword'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" class="settings-field-value-change-handler" name="mainwp_edit_monitor_keyword" id="mainwp_edit_monitor_keyword" value="<?php echo esc_attr( $mo_settings['keyword'] ); ?>"/>
```

### ⚫ XSS — `class/class-mainwp-uptime-monitoring-edit.php:529` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -529 +529 @@
+                    // FIX: esc_html( $mo_settings['interval'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="mainwp_edit_monitor_interval_hidden" class="settings-field-value-change-handler" id="mainwp_edit_monitor_interval_hidden" value="<?php echo intval( $mo_settings['interval'] ); ?>" />
```

### ⚫ XSS — `class/class-mainwp-uptime-monitoring-edit.php:541` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -541 +541 @@
+                    // FIX: esc_html( $mo_settings['timeout'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="mainwp_edit_monitor_timeout_number" class="settings-field-value-change-handler" id="mainwp_edit_monitor_timeout_number" value="<?php echo intval( $mo_settings['timeout'] ); ?>" />
```

### ⚫ XSS — `class/class-mainwp-uptime-monitoring-edit.php:564` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -564 +564 @@
+                                // FIX: esc_html( $mo_settings['maxretries'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <option value="-1" <?php echo -1 === (int) $mo_settings['maxretries'] ? 'selected' : ''; ?>><?php esc_html_e( 'Use global setting', 'mainwp' ); ?></option>
```

### ⚫ XSS — `class/class-mainwp-uptime-monitoring-edit.php:634` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -634 +634 @@
+                        // FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
                         <option value="<?php echo esc_attr( $val ); ?>" <?php echo intval( $mo_settings['retention_limits'] ) === $val ? 'selected' : ''; ?>><?php echo esc_html( $label ); ?></option>
```

### ⚫ XSS — `class/class-mainwp-uptime-monitoring-edit.php:712` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -712 +712 @@
+                            // FIX: esc_html( $mo_settings['interval'] )   /* or esc_attr / wp_kses_post depending on context */
                             jQuery('#mainwp_edit_monitor_interval_slider').slider('set value', interval_values.indexOf(<?php echo intval( $mo_settings['interval'] ); ?>));
```

### ⚫ XSS — `class/class-mainwp-uptime-monitoring-edit.php:741` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -741 +741 @@
+                            // FIX: esc_html( $mo_settings['timeout'] )   /* or esc_attr / wp_kses_post depending on context */
                             jQuery('#mainwp_edit_monitor_timeout_slider').slider('set value', timeouts_values.indexOf(<?php echo intval( $mo_settings['timeout'] ); ?>));
```

### ⚫ XSS — `class/class-mainwp-uptime-monitoring-edit.php:809` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-uptime-monitoring-edit.php
+++ b/class/class-mainwp-uptime-monitoring-edit.php
@@ -809 +809 @@
+                    // FIX: esc_html( $site_id )   /* or esc_attr / wp_kses_post depending on context */
                     <a class="" href="admin.php?page=managesites&id=<?php echo intval( $site_id ); ?>&monitor_wpid=<?php echo intval( $site_id ); ?>&sub_monitor_id=<?php echo intval( $sub['monitor_id'] ); ?>"><?php echo ( ! empty( $sub['suburl'] ) ) ? esc_html( $mo_settings['url'] . $sub['suburl'] ) : esc_html__( 'Invalid sub URL: field is empty.', 'mainwp' ); ?></a>
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:566` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -566 +566 @@
+                                    // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                     <button id="mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_create_full_backup" website_id="<?php echo intval( $website['id'] ); ?>" class="ui mini green button"><?php esc_html_e( 'Backup Files &amp; Database', 'mainwp' ); ?></button>
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:567` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -567 +567 @@
+                                    // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                     <button id="mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_create_wptk_backup" website_id="<?php echo intval( $website['id'] ); ?>" class="ui mini green button hidden"><?php esc_html_e( 'Backup Now', 'mainwp' ); ?></button>
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:569` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -569 +569 @@
+                                    // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                     <button id="mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_individual_create_backup" website_id="<?php echo intval( $website['id'] ); ?>" class="ui mini green button"><?php esc_html_e( 'Backup Now', 'mainwp' ); ?></button>
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:571` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -571 +571 @@
+                                // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                 <button id="mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_refresh_available_backups" website_id="<?php echo intval( $website['id'] ); ?>" class="ui mini green button"><?php esc_html_e( 'Refresh Available Backups', 'mainwp' ); ?></button>
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:602` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -602 +602 @@
+                                        // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                         <button id="mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_cancel_backups" website_id="<?php echo intval( $website['id'] ); ?>" class="ui mini button"><?php esc_html_e( 'Disable & Remove Backups on This Linode', 'mainwp' ); ?></button>
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:615` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -615 +615 @@
+                                        // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                         <button id="mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_delete_backup" website_id="<?php echo intval( $website['id'] ); ?>" class="ui mini button"><?php esc_html_e( 'Delete 24hr Restore Point', 'mainwp' ); ?></button>
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:748` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -748 +748 @@
+                                    // FIX: esc_html( $backup_date )   /* or esc_attr / wp_kses_post depending on context */
                                     <td class="collapsing"><?php echo esc_html( $backup_date ); ?></td>
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:751` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -751 +751 @@
+                                        // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                         <button id="kinsta_restore_button" class="ui circular icon button mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_restore_backup item"
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:759` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -759 +759 @@
+                                        // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                         <button id="kinsta_delete_button" class="ui circular icon button mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_delete_backup item"
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:895` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -895 +895 @@
+                                    // FIX: esc_html( $backup_date )   /* or esc_attr / wp_kses_post depending on context */
                                     <td class="collapsing"><?php echo esc_html( $backup_date ); ?></td>
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:898` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -898 +898 @@
+                                        // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                         <button id="plesk_restore_button" class="ui circular mini icon button mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_restore_backup item"
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:916` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -916 +916 @@
+                                        // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                         <a id="plesk_download_button" class="ui circular mini icon button  mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_downlaod_backup item"
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:927` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -927 +927 @@
+                                        // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                         <button id="plesk_delete_button" class="ui circular mini icon button mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_delete_backup item"
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:1017` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -1017 +1017 @@
+                                            // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                             <a id="cpanel_automatic_backup_button" class="mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_restore_backup item"
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:1073` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -1073 +1073 @@
+                                        // FIX: esc_html( $backup_date )   /* or esc_attr / wp_kses_post depending on context */
                                         <td class="collapsing"><?php echo esc_html( $backup_date ); ?></td>
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:1106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -1106 +1106 @@
+                                                // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                                 <button id="mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_create_database_backup" website_id="<?php echo intval( $website['id'] ); ?>" class="ui primary elastic green button"><?php esc_html_e( 'Backup', 'mainwp' ); ?></button>
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:1125` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -1125 +1125 @@
+                                        // FIX: esc_html( $backup_date )   /* or esc_attr / wp_kses_post depending on context */
                                         <td class="collapsing"><?php echo esc_html( $backup_date ); ?></td>
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:1127` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -1127 +1127 @@
+                                            // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                             <a id="database_backup_button" class="mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_restore_database_backup item"
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:1206` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -1206 +1206 @@
+                                            // FIX: esc_html( $backup_date )   /* or esc_attr / wp_kses_post depending on context */
                                             <td class=""><?php echo esc_html( $backup_date ); ?></td>
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:1209` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -1209 +1209 @@
+                                                // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                                 <button class="ui mini icon button mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_restore_wptk_backup item"
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:1225` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -1225 +1225 @@
+                                                // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                                 <button class="ui mini icon button mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_download_wptk_backup item"
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:1234` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -1234 +1234 @@
+                                                // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                                 <button class="ui mini icon button mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_delete_wptk_backup item"
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:1295` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -1295 +1295 @@
+                                        // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                         <a class="mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_restore_backup ui mini icon button"
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:1302` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -1302 +1302 @@
+                                        // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                         <a class="mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_delete_backup ui mini icon button"
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:1318` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -1318 +1318 @@
+                                        // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                         <a class="mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_restore_backup ui mini icon button"
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:1325` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -1325 +1325 @@
+                                        // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                         <a class="mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_delete_backup ui mini icon button"
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:1374` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -1374 +1374 @@
+                                        // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                         <a class="mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_restore_backup ui mini icon button" website_id="<?php echo intval( $website['id'] ); ?>" backup_date="<?php echo esc_attr( $backup ); ?>" href="javascript:void(0)"><i class="undo icon"></i></a>
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:1430` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -1430 +1430 @@
+                                        // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                         <a class="mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_restore_backup ui mini icon button" website_id="<?php echo intval( $website['id'] ); ?>" snapshot_id="<?php echo esc_attr( $backup->id ); ?>" href="javascript:void(0)"><i class="undo icon"></i></a>
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:1431` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -1431 +1431 @@
+                                        // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                         <a class="mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_delete_backup ui mini icon button" website_id="<?php echo intval( $website['id'] ); ?>" snapshot_id="<?php echo esc_attr( $backup->id ); ?>" href="javascript:void(0)"><i class="trash icon"></i></a>
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:1449` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -1449 +1449 @@
+                                        // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                         <a class="mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_restore_backup ui mini icon button"
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:1455` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -1455 +1455 @@
+                                        // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                         <a class="mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_delete_backup ui mini icon button"
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:1516` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -1516 +1516 @@
+                                        // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                         <a class="mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_restore_backup ui mini icon button"
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:1536` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -1536 +1536 @@
+                                        // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                         <a class="mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_restore_backup ui mini icon button"
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:1588` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -1588 +1588 @@
+                                    // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                     <a class="mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_restore_backup ui mini icon button"
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-3rd-party.php:1594` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-3rd-party.php
+++ b/modules/api-backups/classes/class-api-backups-3rd-party.php
@@ -1594 +1594 @@
+                                    // FIX: esc_html( $backup_api )   /* or esc_attr / wp_kses_post depending on context */
                                     <a class="mainwp_3rd_party_api_<?php echo esc_attr( $backup_api ); ?>_action_delete_backup ui mini icon button"
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-settings.php:1197` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-settings.php
+++ b/modules/api-backups/classes/class-api-backups-settings.php
@@ -1197 +1197 @@
+                                // FIX: esc_html( $cpanel_account_password )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="password" name="mainwp_cpanel_account_password" id="mainwp_cpanel_account_password" value="<?php echo esc_attr( MainWP_Credential_Render::value_for_input( ! empty( $cpanel_account_password ) ) ); ?>" autocomplete="new-password" /> <?php // phpcs:ignore WordPress.Security.NonceVerification.Missing -- No action performed, just rendering a password field. ?><!-- NOSONAR -->
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-settings.php:1244` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-settings.php
+++ b/modules/api-backups/classes/class-api-backups-settings.php
@@ -1244 +1244 @@
+                                // FIX: esc_html( $plesk_api_key )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="password" name="mainwp_plesk_api_key" id="mainwp_plesk_api_key" value="<?php echo esc_attr( MainWP_Credential_Render::value_for_input( ! empty( $plesk_api_key ) ) ); ?>" autocomplete="new-password" /> <?php // phpcs:ignore WordPress.Security.NonceVerification.Missing -- NOSONAR - No action performed, just rendering a password field. ?>
```

### ⚫ XSS — `modules/api-backups/classes/class-api-backups-settings.php:1290` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/api-backups/classes/class-api-backups-settings.php
+++ b/modules/api-backups/classes/class-api-backups-settings.php
@@ -1290 +1290 @@
+                                // FIX: esc_html( $kinsta_api_key )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="password" name="mainwp_kinsta_api_key" id="mainwp_kinsta_api_key" value="<?php echo esc_attr( MainWP_Credential_Render::value_for_input( ! empty( $kinsta_api_key ) ) ); ?>" autocomplete="new-password" /> <?php // phpcs:ignore WordPress.Security.NonceVerification.Missing -- no action performed, just rendering a password field. ?><!-- NOSONAR -->
```

### ⚫ XSS — `pages/page-mainwp-install-bulk.php:189` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-install-bulk.php
+++ b/pages/page-mainwp-install-bulk.php
@@ -189 +189 @@
+                                    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                                     return 'admin.php?page=<?php echo isset( $_GET['page'] ) ? esc_js( sanitize_text_field( wp_unslash( $_GET['page'] ) ) ) : ''; //phpcs:ignore WordPress.Security.NonceVerification.Recommended -- verified. ?>';
```

### ⚫ XSS — `pages/page-mainwp-manage-sites.php:2354` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-manage-sites.php
+++ b/pages/page-mainwp-manage-sites.php
@@ -2354 +2354 @@
+                    // FIX: esc_html( $total_sites )   /* or esc_attr / wp_kses_post depending on context */
                     <div class="sixteen wide column"><a href="#" class="ui mini basic button" id="mainwp-managesites-import-row" data-default-row="<?php echo esc_attr( $total_sites ); ?>" data-page-setup="<?php echo esc_attr( $is_page_setup ); ?>"><?php esc_html_e( 'Add New Row', 'mainwp' ); ?></a></div>
```

### ⚫ XSS — `pages/page-mainwp-page.php:1144` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-page.php
+++ b/pages/page-mainwp-page.php
@@ -1144 +1144 @@
+                            // FIX: esc_html( $page['title'] )   /* or esc_attr / wp_kses_post depending on context */
                             <abbr title="<?php echo esc_html( $page['title'] ); ?>">
```

### ⚫ XSS — `pages/page-mainwp-page.php:1146` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-page.php
+++ b/pages/page-mainwp-page.php
@@ -1146 +1146 @@
+                                    // FIX: esc_html( $website )   /* or esc_attr / wp_kses_post depending on context */
                                     <a class="row-title" href="<?php MainWP_Site_Open::get_open_site_admin_link( $website->id, true ); //phpcs:ignore -- ok. ?>&location=<?php echo esc_attr( base64_encode( 'post.php?post=' . $page['id'] . '&action=edit' ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions -- base64_encode used for http encoding compatible. ?>&_opennonce=<?php echo esc_html( wp_create_nonce( 'mainwp-admin-nonce' ) ); ?>" target="_blank" title="Edit '<?php echo esc_html( $page['title'] ); ?>'?"><?php echo esc_html( $page['title'] ); ?></a>
```

### ⚫ XSS — `pages/page-mainwp-page.php:1148` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-page.php
+++ b/pages/page-mainwp-page.php
@@ -1148 +1148 @@
+                                    // FIX: esc_html( $page['title'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <?php echo esc_html( $page['title'] ); ?>
```

### ⚫ XSS — `pages/page-mainwp-page.php:1155` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-page.php
+++ b/pages/page-mainwp-page.php
@@ -1155 +1155 @@
+                        // FIX: esc_html( $page['author'] )   /* or esc_attr / wp_kses_post depending on context */
                         <?php echo esc_html( $page['author'] ); ?>
```

### ⚫ XSS — `pages/page-mainwp-page.php:1160` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-page.php
+++ b/pages/page-mainwp-page.php
@@ -1160 +1160 @@
+                                // FIX: esc_html( $page['comment_count'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <span class="comment-count"><abbr title="<?php echo esc_attr( $page['comment_count'] ); ?>"><?php echo esc_html( $page['comment_count'] ); ?></abbr></span>
```

### ⚫ XSS — `pages/page-mainwp-page.php:1165` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-page.php
+++ b/pages/page-mainwp-page.php
@@ -1165 +1165 @@
+                        // FIX: esc_html( $raw_dts )   /* or esc_attr / wp_kses_post depending on context */
                         <abbr raw_value="<?php echo esc_attr( $raw_dts ); ?>" title="<?php echo esc_attr( $page['dts'] ); ?>"><?php echo esc_html( $page['dts'] ); ?></abbr>
```

### ⚫ XSS — `pages/page-mainwp-page.php:1167` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-page.php
+++ b/pages/page-mainwp-page.php
@@ -1167 +1167 @@
+                    // FIX: esc_html( $page['status'] )   /* or esc_attr / wp_kses_post depending on context */
                     <td class="status column-status not-selectable <?php echo 'trash' === $page['status'] ? 'post-trash' : ''; ?>"><?php echo esc_html( static::get_status( $page['status'] ) ); ?>
```

### ⚫ XSS — `pages/page-mainwp-page.php:1194` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-page.php
+++ b/pages/page-mainwp-page.php
@@ -1194 +1194 @@
+                        // FIX: esc_html( $page['id'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input class="pageId" type="hidden" name="id" value="<?php echo intval( $page['id'] ); ?>"/>
```

### ⚫ XSS — `pages/page-mainwp-page.php:1210` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-page.php
+++ b/pages/page-mainwp-page.php
@@ -1210 +1210 @@
+                                    // FIX: esc_html( $website )   /* or esc_attr / wp_kses_post depending on context */
                                     <a class="item" href="<?php echo esc_html( $website->url ) . ( '/' !== substr( $website->url, -1 ) ? '/' : '' ) . '?p=' . intval( $page['id'] ); ?>" target="_blank"><?php esc_html_e( 'View', 'mainwp' ); ?></a>
```

### ⚫ XSS — `pages/page-mainwp-plugins.php:1990` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-plugins.php
+++ b/pages/page-mainwp-plugins.php
@@ -1990 +1990 @@
+                                // FIX: esc_html( $_GET['s'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <input id="mainwp-search-plugins-form-field" class="prompt" type="text" placeholder="<?php esc_attr_e( 'Search plugins...', 'mainwp' ); ?>" value="<?php echo isset( $_GET['s'] ) ? esc_html( sanitize_text_field( wp_unslash( $_GET['s'] ) ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized ?>">
```

### ⚫ XSS — `pages/page-mainwp-post.php:739` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-post.php
+++ b/pages/page-mainwp-post.php
@@ -739 +739 @@
+            // FIX: esc_html( $_REQUEST['siteid'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<script>jQuery(function(){ mainwp_show_post(  ' . intval( $_REQUEST['siteid'] ) . ', ' . intval( $_REQUEST['postid'] ) . ', undefined ) } );</script>';
```

### ⚫ XSS — `pages/page-mainwp-post.php:741` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-post.php
+++ b/pages/page-mainwp-post.php
@@ -741 +741 @@
+            // FIX: esc_html( $_REQUEST['siteid'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<script>jQuery(function(){ mainwp_show_post( ' . intval( $_REQUEST['siteid'] ) . ', undefined, ' . intval( $_REQUEST['userid'] ) . ' ) } );</script>';
```

### ⚫ XSS — `pages/page-mainwp-rest-api-page.php:774` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-rest-api-page.php
+++ b/pages/page-mainwp-rest-api-page.php
@@ -774 +774 @@
+                            // FIX: esc_html( $enabled )   /* or esc_attr / wp_kses_post depending on context */
                             <td><?php echo $enabled ? '<span class="ui green fluid label">' . esc_html__( 'Enabled', 'mainwp' ) . '</span>' : '<span class="ui gray fluid label">' . esc_html__( 'Disabled', 'mainwp' ) . '</span>'; ?>
```

### ⚫ XSS — `pages/page-mainwp-rest-api-page.php:930` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-rest-api-page.php
+++ b/pages/page-mainwp-rest-api-page.php
@@ -930 +930 @@
+                            // FIX: esc_html( $enabled )   /* or esc_attr / wp_kses_post depending on context */
                             <td><?php echo $enabled ? '<span class="ui green fluid label">' . esc_html__( 'Enabled', 'mainwp' ) . '</span>' : '<span class="ui gray fluid label">' . esc_html__( 'Disabled', 'mainwp' ) . '</span>'; ?>
```

### ⚫ XSS — `pages/page-mainwp-rest-api-page.php:1494` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-rest-api-page.php
+++ b/pages/page-mainwp-rest-api-page.php
@@ -1494 +1494 @@
+                                // FIX: esc_html( $el_id_en_res_api_1 )   /* or esc_attr / wp_kses_post depending on context */
                                 id="<?php echo esc_attr( $el_id_en_res_api_1 ); ?>" value="1" <?php echo $enabled ? 'checked="true"' : ''; ?>
```

### ⚫ XSS — `pages/page-mainwp-rest-api-page.php:1615` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-rest-api-page.php
+++ b/pages/page-mainwp-rest-api-page.php
@@ -1615 +1615 @@
+                                // FIX: esc_html( $el_id_en_res_api_2 )   /* or esc_attr / wp_kses_post depending on context */
                                 id="<?php echo esc_attr( $el_id_en_res_api_2 ); ?>" value="1" <?php echo $enabled ? 'checked="true"' : ''; ?>
```

### ⚫ XSS — `pages/page-mainwp-server-information-handler.php:632` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-server-information-handler.php
+++ b/pages/page-mainwp-server-information-handler.php
@@ -632 +632 @@
+        // FIX: esc_html( $_SERVER['HTTP_ACCEPT'] )   /* or esc_attr / wp_kses_post depending on context */
         echo isset( $_SERVER['HTTP_ACCEPT'] ) ? esc_html( sanitize_text_field( wp_unslash( $_SERVER['HTTP_ACCEPT'] ) ) ) : '';
```

### ⚫ XSS — `pages/page-mainwp-server-information-handler.php:640` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-server-information-handler.php
+++ b/pages/page-mainwp-server-information-handler.php
@@ -640 +640 @@
+        // FIX: esc_html( $_SERVER['HTTP_ACCEPT_CHARSET'] )   /* or esc_attr / wp_kses_post depending on context */
         echo ( ! isset( $_SERVER['HTTP_ACCEPT_CHARSET'] ) || empty( $_SERVER['HTTP_ACCEPT_CHARSET'] ) ) ? esc_html__( 'N/A', 'mainwp' ) : esc_html( sanitize_text_field( wp_unslash( $_SERVER['HTTP_ACCEPT_CHARSET'] ) ) );
```

### ⚫ XSS — `pages/page-mainwp-server-information-handler.php:648` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-server-information-handler.php
+++ b/pages/page-mainwp-server-information-handler.php
@@ -648 +648 @@
+        // FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
         echo isset( $_SERVER['HTTP_HOST'] ) ? esc_html( sanitize_text_field( wp_unslash( $_SERVER['HTTP_HOST'] ) ) ) : '';
```

### ⚫ XSS — `pages/page-mainwp-server-information-handler.php:655` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-server-information-handler.php
+++ b/pages/page-mainwp-server-information-handler.php
@@ -655 +655 @@
+        // FIX: esc_html( $_SERVER['HTTP_REFERER'] )   /* or esc_attr / wp_kses_post depending on context */
         echo isset( $_SERVER['HTTP_REFERER'] ) ? esc_url( sanitize_text_field( wp_unslash( $_SERVER['HTTP_REFERER'] ) ) ) : '';
```

### ⚫ XSS — `pages/page-mainwp-server-information-handler.php:662` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-server-information-handler.php
+++ b/pages/page-mainwp-server-information-handler.php
@@ -662 +662 @@
+        // FIX: esc_html( $_SERVER['HTTP_USER_AGENT'] )   /* or esc_attr / wp_kses_post depending on context */
         echo isset( $_SERVER['HTTP_USER_AGENT'] ) ? esc_html( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) ) : '';
```

### ⚫ XSS — `pages/page-mainwp-server-information-handler.php:769` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-server-information-handler.php
+++ b/pages/page-mainwp-server-information-handler.php
@@ -769 +769 @@
+        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
         echo isset( $_SERVER['REQUEST_URI'] ) ? esc_html( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) ) : '';
```

### ⚫ XSS — `pages/page-mainwp-themes.php:1828` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-themes.php
+++ b/pages/page-mainwp-themes.php
@@ -1828 +1828 @@
+                                    // FIX: esc_html( $_GET['s'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <div class="ui icon mini input mainwp-bulk-install-showhide-content" id="mainwp-search-themes-input-container" skeyword="<?php echo isset( $_GET['s'] ) ? esc_html( sanitize_text_field( wp_unslash( $_GET['s'] ) ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized ?>"></div>
```

### ⚫ XSS — `pages/page-mainwp-user.php:1641` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-user.php
+++ b/pages/page-mainwp-user.php
@@ -1641 +1641 @@
+                                        // FIX: esc_html( $_POST['user_login'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input type="text" id="user_login" name="user_login" value="<?php echo ( isset( $_POST['user_login'] ) ) ? esc_html( sanitize_text_field( wp_unslash( $_POST['user_login'] ) ) ) : ''; ?>">
```

### ⚫ XSS — `pages/page-mainwp-user.php:1649` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-user.php
+++ b/pages/page-mainwp-user.php
@@ -1649 +1649 @@
+                                        // FIX: esc_html( $_POST['email'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input type="text" id="email" name="email" value="<?php echo ( isset( $_POST['email'] ) ) ? esc_html( sanitize_text_field( wp_unslash( $_POST['email'] ) ) ) : ''; ?>">
```

### ⚫ XSS — `pages/page-mainwp-user.php:1657` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-user.php
+++ b/pages/page-mainwp-user.php
@@ -1657 +1657 @@
+                                        // FIX: esc_html( $_POST['first_name'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input type="text" id="first_name" name="first_name" value="<?php echo ( isset( $_POST['first_name'] ) ) ? esc_html( sanitize_text_field( wp_unslash( $_POST['first_name'] ) ) ) : ''; ?>">
```

### ⚫ XSS — `pages/page-mainwp-user.php:1665` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-user.php
+++ b/pages/page-mainwp-user.php
@@ -1665 +1665 @@
+                                        // FIX: esc_html( $_POST['last_name'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input type="text" id="last_name" name="last_name" value="<?php echo ( isset( $_POST['last_name'] ) ) ? esc_html( sanitize_text_field( wp_unslash( $_POST['last_name'] ) ) ) : ''; ?>">
```

### ⚫ XSS — `pages/page-mainwp-user.php:1673` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-user.php
+++ b/pages/page-mainwp-user.php
@@ -1673 +1673 @@
+                                        // FIX: esc_html( $_POST['url'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input type="text" id="url" name="url" value="<?php echo ( isset( $_POST['url'] ) ) ? esc_url_raw( wp_unslash( $_POST['url'] ) ) : ''; ?>">
```

### ⚫ XSS — `pages/page-mainwp-user.php:1691` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-user.php
+++ b/pages/page-mainwp-user.php
@@ -1691 +1691 @@
+                                    // FIX: esc_html( $_POST['send_password'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <input type="checkbox" name="send_password" id="send_password" <?php echo ( isset( $_POST['send_password'] ) ) ? esc_html( 'checked' ) : ''; ?> >
```

### ⚫ XSS — `pages/page-mainwp-user.php:1720` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/page-mainwp-user.php
+++ b/pages/page-mainwp-user.php
@@ -1720 +1720 @@
+                                            // FIX: esc_html( $r )   /* or esc_attr / wp_kses_post depending on context */
                                             <option value="<?php echo esc_html( $r ); ?>" <?php echo ( isset( $_POST['role'] ) && $_POST['role'] === $r ) ? esc_html( 'selected' ) : ''; ?>><?php echo esc_html( $n ); ?></option>
```

---

```
======================================
Round Summary

Target:          mainwp
Version:         6.1.4
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      47  FalsePositives(x-verified): 101
Root Cause:      $str = file_get_contents( $tmp_name );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

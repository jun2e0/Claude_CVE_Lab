# Vulnerability Scan Report — `podlove-podcasting-plugin-for-wordpress` v4.5.3

- Generated: 2026-07-25 16:47:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9d702f5335ba0c6bba33efe67ba29da0aaad809c8b9b2e85ac65db9842984917`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 17 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 4 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 5 |
| ⚫ likely_false_positive | 18 |

## Findings (candidates / confirmed)

### 🟠 XSS — `lib/modules/contributors/contributors.php:783` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/modules/contributors/contributors.php
+++ b/lib/modules/contributors/contributors.php
@@ -783 +783 @@
+                                // FIX: esc_html( $group )   /* or esc_attr / wp_kses_post depending on context */
                                 echo "<option value='".$group->id."' ".($group->id == $selected_filter['group'] ? 'selected' : '').'>'.$group->title.'</option>';
```

### 🟠 XSS — `lib/modules/contributors/contributors.php:792` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/modules/contributors/contributors.php
+++ b/lib/modules/contributors/contributors.php
@@ -792 +792 @@
+                                // FIX: esc_html( $role )   /* or esc_attr / wp_kses_post depending on context */
                                 echo "<option value='".$role->id."' ".($role->id == $selected_filter['role'] ? 'selected' : '').'>'.$role->title.'</option>';
```

### 🟠 XSS — `lib/modules/contributors/settings/generic_entity_settings.php:104` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/modules/contributors/settings/generic_entity_settings.php
+++ b/lib/modules/contributors/settings/generic_entity_settings.php
@@ -104 +104 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo sprintf($this->labels['delete_confirm'], $title); ?>
```

### 🟠 XSS — `lib/modules/contributors/settings/generic_entity_settings.php:109` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/modules/contributors/settings/generic_entity_settings.php
+++ b/lib/modules/contributors/settings/generic_entity_settings.php
@@ -109 +109 @@
+					// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 					<?php echo self::get_action_link($this->get_entity_slug(), $entity->id, $this->labels['delete_button_keep'], 'keep', 'button-primary'); ?>
```

### 🟠 XSS — `lib/modules/networks/settings/podcast_lists.php:78` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/modules/networks/settings/podcast_lists.php
+++ b/lib/modules/networks/settings/podcast_lists.php
@@ -78 +78 @@
+						// FIX: esc_html( $list )   /* or esc_attr / wp_kses_post depending on context */
 						<?php echo sprintf(__('You selected to delete the list "%s". Please confirm this action.', 'podlove-podcasting-plugin-for-wordpress'), $list->title); ?>
```

### 🟠 XSS — `lib/modules/networks/settings/podcast_lists.php:82` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/modules/networks/settings/podcast_lists.php
+++ b/lib/modules/networks/settings/podcast_lists.php
@@ -82 +82 @@
+					// FIX: esc_html( $list )   /* or esc_attr / wp_kses_post depending on context */
 					<?php echo self::get_action_link($list, __('Delete list permanently', 'podlove-podcasting-plugin-for-wordpress'), 'delete', 'button'); ?>
```

### 🟠 XSS — `lib/modules/networks/settings/podcast_lists.php:83` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/modules/networks/settings/podcast_lists.php
+++ b/lib/modules/networks/settings/podcast_lists.php
@@ -83 +83 @@
+					// FIX: esc_html( $list )   /* or esc_attr / wp_kses_post depending on context */
 					<?php echo self::get_action_link($list, __('Don\'t change anything', 'podlove-podcasting-plugin-for-wordpress'), 'keep', 'button-primary'); ?>
```

### 🟠 XSS — `lib/modules/networks/settings/podcast_lists.php:212` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/modules/networks/settings/podcast_lists.php
+++ b/lib/modules/networks/settings/podcast_lists.php
@@ -212 +212 @@
+        // FIX: esc_html( $list )   /* or esc_attr / wp_kses_post depending on context */
         echo '<h3>'.sprintf(__('Edit list: %s', 'podlove-podcasting-plugin-for-wordpress'), $list->title).'</h3>';
```

### 🟠 HEADER_INJECTION — `lib/modules/podlove_web_player/player_v4/module.php:169` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/lib/modules/podlove_web_player/player_v4/module.php
+++ b/lib/modules/podlove_web_player/player_v4/module.php
@@ -169 +169 @@
+            // FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_ORIGIN'] )
             header("Access-Control-Allow-Origin: {$_SERVER['HTTP_ORIGIN']}");
```

### 🟠 HEADER_INJECTION — `lib/modules/podlove_web_player/player_v4/module.php:181` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/lib/modules/podlove_web_player/player_v4/module.php
+++ b/lib/modules/podlove_web_player/player_v4/module.php
@@ -181 +181 @@
+                // FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_ACCESS_CONTROL_REQUEST_HEADERS'] )
                 header("Access-Control-Allow-Headers: {$_SERVER['HTTP_ACCESS_CONTROL_REQUEST_HEADERS']}");
```

### 🟠 HEADER_INJECTION — `lib/modules/podlove_web_player/podigee/module.php:75` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/lib/modules/podlove_web_player/podigee/module.php
+++ b/lib/modules/podlove_web_player/podigee/module.php
@@ -75 +75 @@
+            // FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_ORIGIN'] )
             header("Access-Control-Allow-Origin: {$_SERVER['HTTP_ORIGIN']}");
```

### 🟠 HEADER_INJECTION — `lib/modules/podlove_web_player/podigee/module.php:87` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/lib/modules/podlove_web_player/podigee/module.php
+++ b/lib/modules/podlove_web_player/podigee/module.php
@@ -87 +87 @@
+                // FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_ACCESS_CONTROL_REQUEST_HEADERS'] )
                 header("Access-Control-Allow-Headers: {$_SERVER['HTTP_ACCESS_CONTROL_REQUEST_HEADERS']}");
```

### 🟠 XSS — `lib/modules/seasons/settings/settings.php:269` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/modules/seasons/settings/settings.php
+++ b/lib/modules/seasons/settings/settings.php
@@ -269 +269 @@
+        // FIX: esc_html( $season )   /* or esc_attr / wp_kses_post depending on context */
         echo '<h3>'.sprintf(__('Edit Season: %s', 'podlove-podcasting-plugin-for-wordpress'), $season->title).'</h3>';
```

### 🟠 XSS — `lib/modules/shows/settings/settings.php:90` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/modules/shows/settings/settings.php
+++ b/lib/modules/shows/settings/settings.php
@@ -90 +90 @@
+								// FIX: esc_html( $show )   /* or esc_attr / wp_kses_post depending on context */
 								<?php echo sprintf(__('You selected to delete the show "%s". Please confirm this action.', 'podlove-podcasting-plugin-for-wordpress'), $show->title); ?>
```

### 🟠 XSS — `lib/modules/shows/settings/settings.php:94` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/modules/shows/settings/settings.php
+++ b/lib/modules/shows/settings/settings.php
@@ -94 +94 @@
+							// FIX: esc_html( $show )   /* or esc_attr / wp_kses_post depending on context */
 							<?php echo self::get_action_link($show, __('Delete permanently', 'podlove-podcasting-plugin-for-wordpress', $show->id), 'delete', 'button'); ?>
```

### 🟠 XSS — `lib/modules/shows/settings/settings.php:95` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/modules/shows/settings/settings.php
+++ b/lib/modules/shows/settings/settings.php
@@ -95 +95 @@
+							// FIX: esc_html( $show )   /* or esc_attr / wp_kses_post depending on context */
 							<?php echo self::get_action_link($show, __('Don\'t change anything', 'podlove-podcasting-plugin-for-wordpress', $show->id), 'keep', 'button-primary'); ?>
```

### 🟠 XSS — `lib/modules/shows/settings/settings.php:341` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/modules/shows/settings/settings.php
+++ b/lib/modules/shows/settings/settings.php
@@ -341 +341 @@
+        // FIX: esc_html( $show )   /* or esc_attr / wp_kses_post depending on context */
         echo '<h3>'.sprintf(__('Edit Show: %s', 'podlove-podcasting-plugin-for-wordpress'), $show->title).'</h3>';
```

### 🟢 LFI — `lib/modules/import_export/import/podcast_import_job_trait.php:26` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $filename)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/lib/modules/import_export/import/podcast_import_job_trait.php
+++ b/lib/modules/import_export/import/podcast_import_job_trait.php
@@ -26 +26 @@
+// FIX: use an allowlist; validate_file($zp) and restrict to a known base dir
 if (($zp = fopen($filename, 'r')) !== false) {
```

### 🟢 XSS — `lib/modules/import_export/import/podcast_importer.php:78` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/lib/modules/import_export/import/podcast_importer.php
+++ b/lib/modules/import_export/import/podcast_importer.php
@@ -78 +78 @@
+// FIX: esc_html( $file['error'] )   /* or esc_attr / wp_kses_post depending on context */
 print_r($file['error']);
```

### 🔵 SSRF — `lib/ajax/ajax.php:861` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches wp_remote, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/ajax/ajax.php
+++ b/lib/ajax/ajax.php
@@ -861 +861 @@
+        // FIX: wp_http_validate_url( $r ) + host allowlist before the request
         $r = wp_remote_head($file_url);
```

### 🔵 FILE_UPLOAD — `lib/modules/import_export/import/podcast_importer.php:69` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/modules/import_export/import/podcast_importer.php
+++ b/lib/modules/import_export/import/podcast_importer.php
@@ -69 +69 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $file = wp_handle_upload($_FILES['podlove_import'], [
```

### 🔵 FILE_UPLOAD — `lib/modules/import_export/import/tracking_importer.php:57` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/modules/import_export/import/tracking_importer.php
+++ b/lib/modules/import_export/import/tracking_importer.php
@@ -57 +57 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $file = wp_handle_upload($_FILES['podlove_import_tracking'], ['test_form' => false]);
```

### 🔵 XSS — `lib/modules/import_export/import/tracking_importer.php:66` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/modules/import_export/import/tracking_importer.php
+++ b/lib/modules/import_export/import/tracking_importer.php
@@ -66 +66 @@
+            // FIX: esc_html( $file['error'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<div class="error"><p>'.$file['error'].'</p></div>';
```

### ⚪ XSS — `lib/modules/networks/settings/podcast_lists.php:329` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/modules/networks/settings/podcast_lists.php
+++ b/lib/modules/networks/settings/podcast_lists.php
@@ -329 +329 @@
+							// FIX: esc_html( $list )   /* or esc_attr / wp_kses_post depending on context */
 							var existing_podcasts = <?php echo is_null($list->podcasts) ? '[]' : $list->podcasts; ?>;
```

### ⚪ XSS — `lib/settings/episode_asset.php:128` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/settings/episode_asset.php
+++ b/lib/settings/episode_asset.php
@@ -128 +128 @@
+									// FIX: esc_html( $asset )   /* or esc_attr / wp_kses_post depending on context */
 									<?php echo sprintf(__('There are %s connected media files.', 'podlove-podcasting-plugin-for-wordpress'), count($asset->active_media_files())); ?>
```

### ⚪ XSS — `lib/settings/episode_asset.php:147` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/settings/episode_asset.php
+++ b/lib/settings/episode_asset.php
@@ -147 +147 @@
+						// FIX: esc_html( $asset )   /* or esc_attr / wp_kses_post depending on context */
 						<a href="?page=<?php echo self::MENU_SLUG; ?>&amp;action=delete&amp;episode_asset=<?php echo $asset->id; ?>&amp;force=1&amp;_podlove_nonce=<?php echo wp_create_nonce('update_assets'); ?>">
```

### ⚪ XSS — `lib/settings/feed.php:114` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/settings/feed.php
+++ b/lib/settings/feed.php
@@ -114 +114 @@
+					// FIX: esc_html( $feed )   /* or esc_attr / wp_kses_post depending on context */
 					<?php echo self::get_action_link($feed, __('Delete feed permanently', 'podlove-podcasting-plugin-for-wordpress'), 'delete', 'button'); ?>
```

### ⚪ XSS — `lib/settings/feed.php:115` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/settings/feed.php
+++ b/lib/settings/feed.php
@@ -115 +115 @@
+					// FIX: esc_html( $feed )   /* or esc_attr / wp_kses_post depending on context */
 					<?php echo self::get_action_link($feed, __('Don\'t change anything', 'podlove-podcasting-plugin-for-wordpress'), 'keep', 'button-primary'); ?>
```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/modules/auphonic/auphonic.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:podlove-add-production-for-auphonic-webhook`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_add_episode_for_auphonic_webhook() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/request_id_rehash.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/request_id_rehash.php
+++ b/includes/request_id_rehash.php
@@ -37 +37 @@
+    // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['page'], home_url() ) )
     wp_redirect(admin_url('admin.php?page='.$_REQUEST['page']));
```

### ⚫ OPEN_REDIRECT — `lib/repair.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/repair.php
+++ b/lib/repair.php
@@ -50 +50 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['page'], home_url() ) )
         wp_redirect(admin_url('admin.php?page='.htmlspecialchars($_REQUEST['page'] ?? '')));
```

### ⚫ OPEN_REDIRECT — `lib/settings/tools.php:144` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/settings/tools.php
+++ b/lib/settings/tools.php
@@ -144 +144 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['page'], home_url() ) )
                 wp_redirect(admin_url('admin.php?page='.$_REQUEST['page']));
```

### ⚫ OPEN_REDIRECT — `lib/modules/networks/settings/podcast_lists.php:185` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/modules/networks/settings/podcast_lists.php
+++ b/lib/modules/networks/settings/podcast_lists.php
@@ -185 +185 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $page, home_url() ) )
         wp_redirect(admin_url($page.$show.$action));
```

### ⚫ OPEN_REDIRECT — `lib/modules/seasons/settings/settings.php:167` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/modules/seasons/settings/settings.php
+++ b/lib/modules/seasons/settings/settings.php
@@ -167 +167 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $page, home_url() ) )
         wp_redirect(admin_url($page.$show.$action.implode('', $params)));
```

### ⚫ OPEN_REDIRECT — `lib/modules/shows/settings/settings.php:138` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/modules/shows/settings/settings.php
+++ b/lib/modules/shows/settings/settings.php
@@ -138 +138 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $page, home_url() ) )
         wp_redirect(admin_url($page.$show.$action.implode('', $params)));
```

### ⚫ OPEN_REDIRECT — `lib/settings/episode_asset.php:248` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/settings/episode_asset.php
+++ b/lib/settings/episode_asset.php
@@ -248 +248 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $page, home_url() ) )
         wp_redirect(admin_url($page.$show.$action.implode('', $params)));
```

### ⚫ OPEN_REDIRECT — `lib/settings/feed.php:226` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/settings/feed.php
+++ b/lib/settings/feed.php
@@ -226 +226 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $page, home_url() ) )
         wp_redirect(admin_url($page.$show.$action));
```

### ⚫ XSS — `includes/request_id_rehash.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/request_id_rehash.php
+++ b/includes/request_id_rehash.php
@@ -12 +12 @@
+		// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<a href="<?php echo esc_url(admin_url('admin.php?page='.$_REQUEST['page'].'&action=podlove_rehash_request_ids')); ?>" class="button">
```

### ⚫ XSS — `lib/modules/notifications/settings_tab.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/modules/notifications/settings_tab.php
+++ b/lib/modules/notifications/settings_tab.php
@@ -26 +26 @@
+				// FIX: esc_html( $_REQUEST['podlove_tab'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="podlove_tab" value="<?php echo esc_attr($_REQUEST['podlove_tab']); ?>" />
```

### ⚫ XSS — `lib/repair.php:129` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/repair.php
+++ b/lib/repair.php
@@ -129 +129 @@
+			// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_url(admin_url('admin.php?page='.$_REQUEST['page'].'&repair=1&nonce='.wp_create_nonce('podlove_tools'))); ?>" class="button">
```

### ⚫ XSS — `lib/settings/episode_asset.php:451` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/settings/episode_asset.php
+++ b/lib/settings/episode_asset.php
@@ -451 +451 @@
+        // FIX: esc_html( $episode_asset )   /* or esc_attr / wp_kses_post depending on context */
         echo '<h3>'.sprintf(__('Edit Episode Asset: %s', 'podlove-podcasting-plugin-for-wordpress'), esc_html($episode_asset->title)).'</h3>';
```

### ⚫ XSS — `lib/settings/expert/tab.php:67` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/settings/expert/tab.php
+++ b/lib/settings/expert/tab.php
@@ -67 +67 @@
+					// FIX: esc_html( $_REQUEST['podlove_tab'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="podlove_tab" value="<?php echo esc_attr($_REQUEST['podlove_tab']); ?>" />
```

### ⚫ XSS — `lib/settings/expert/tab/tracking.php:264` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/settings/expert/tab/tracking.php
+++ b/lib/settings/expert/tab/tracking.php
@@ -264 +264 @@
+				// FIX: esc_html( $_REQUEST['podlove_tab'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="podlove_tab" value="<?php echo esc_attr($_REQUEST['podlove_tab']); ?>" />
```

### ⚫ XSS — `lib/settings/expert/tab/web_player.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/settings/expert/tab/web_player.php
+++ b/lib/settings/expert/tab/web_player.php
@@ -39 +39 @@
+				// FIX: esc_html( $_REQUEST['podlove_tab'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="podlove_tab" value="<?php echo esc_attr($_REQUEST['podlove_tab']); ?>" />
```

### ⚫ XSS — `lib/settings/feed.php:107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/settings/feed.php
+++ b/lib/settings/feed.php
@@ -107 +107 @@
+						// FIX: esc_html( $feed )   /* or esc_attr / wp_kses_post depending on context */
 						<?php echo sprintf(__('You selected to delete the feed "%s". Please confirm this action.', 'podlove-podcasting-plugin-for-wordpress'), esc_html($feed->name)); ?>
```

### ⚫ XSS — `lib/settings/feed.php:524` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/settings/feed.php
+++ b/lib/settings/feed.php
@@ -524 +524 @@
+        // FIX: esc_html( $feed )   /* or esc_attr / wp_kses_post depending on context */
         echo '<h3>'.sprintf(__('Edit Feed: %s', 'podlove-podcasting-plugin-for-wordpress'), esc_html($feed->name)).'</h3>';
```

### ⚫ XSS — `lib/settings/tools.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/settings/tools.php
+++ b/lib/settings/tools.php
@@ -44 +44 @@
+			// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_url(admin_url('admin.php?page='.$_REQUEST['page'].'&action=clear_caches&nonce='.wp_create_nonce('podlove_tools'))); ?>" class="button">
```

---

```
======================================
Round Summary

Target:          podlove-podcasting-plugin-for-wordpress
Version:         4.5.3
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      29  FalsePositives(x-verified): 18
Root Cause:      echo "<option value='".$group->id."' ".($group->id == $selected_filter['group'] 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

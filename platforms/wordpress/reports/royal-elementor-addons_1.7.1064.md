# Vulnerability Scan Report — `royal-elementor-addons` v1.7.1064

- Generated: 2026-07-23 00:36:48Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `46d59ec6b599a3be0251b72fafff75bdb12c432f7e84b71a1e8ecb7d310c9670`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 5 |
| 🟣 authz_review | 24 |
| ⚪ needs_review | 36 |
| ⚫ likely_false_positive | 158 |

## Findings (candidates / confirmed)

### 🟢 XSS — `classes/utilities.php:532` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $slug/$template_id)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/utilities.php
+++ b/classes/utilities.php
@@ -532 +532 @@
+// FIX: esc_html( $get_elementor_content )   /* or esc_attr / wp_kses_post depending on context */
 echo ''. $get_elementor_content; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟢 XSS — `modules/image-accordion/widgets/wpr-image-accordion.php:2174` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $settings)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/image-accordion/widgets/wpr-image-accordion.php
+++ b/modules/image-accordion/widgets/wpr-image-accordion.php
@@ -2174 +2174 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="wpr-img-accordion-hover-bg '. $this->get_animation_class( $settings, 'overlay' ) .'">';
```

### 🔵 FILE_UPLOAD — `classes/modules/forms/wpr-file-upload.php:113` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/modules/forms/wpr-file-upload.php
+++ b/classes/modules/forms/wpr-file-upload.php
@@ -113 +113 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		if ( move_uploaded_file( $file['tmp_name'], $upload_path . '/' . $filename ) ) {
```

### 🔵 SSRF — `classes/modules/forms/wpr-send-webhook.php:56` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/modules/forms/wpr-send-webhook.php
+++ b/classes/modules/forms/wpr-send-webhook.php
@@ -56 +56 @@
+		// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		$response = wp_remote_post( trim(get_option('wpr_webhook_url_' . $_POST['wpr_form_id'])), $args );
```

### 🔵 XSS — `classes/modules/wpr-load-more-instagram-posts.php:447` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-load-more-instagram-posts.php
+++ b/classes/modules/wpr-load-more-instagram-posts.php
@@ -447 +447 @@
+                        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                         echo $this->get_elements_by_location( 'above', $settings, $result );
```

### 🔵 XSS — `classes/modules/wpr-load-more-instagram-posts.php:471` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-load-more-instagram-posts.php
+++ b/classes/modules/wpr-load-more-instagram-posts.php
@@ -471 +471 @@
+                        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                         echo $this->get_elements_by_location( 'below', $settings, $result );
```

### 🔵 XSS — `classes/modules/wpr-load-more-tweets.php:462` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-load-more-tweets.php
+++ b/classes/modules/wpr-load-more-tweets.php
@@ -462 +462 @@
+                                          // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                                           echo $this->get_elements_by_location( 'above', $settings, $item );
```

### ⚪ XSS — `admin/plugin-options.php:244` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/plugin-options.php
+++ b/admin/plugin-options.php
@@ -244 +244 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         <a href="?page=wpr-addons&tab=wpr_tab_elements" data-title="Elements" class="nav-tab <?php echo ($active_tab == 'wpr_tab_elements') ? 'nav-tab-active' : ''; ?>">
```

### ⚪ XSS — `admin/plugin-options.php:250` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/plugin-options.php
+++ b/admin/plugin-options.php
@@ -250 +250 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         <a href="?page=wpr-addons&tab=wpr_tab_extensions" data-title="Extensions" class="nav-tab <?php echo ($active_tab == 'wpr_tab_extensions') ? 'nav-tab-active' : ''; ?>">
```

### ⚪ XSS — `admin/plugin-options.php:256` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/plugin-options.php
+++ b/admin/plugin-options.php
@@ -256 +256 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         <a href="?page=wpr-addons&tab=wpr_tab_settings" data-title="Settings" class="nav-tab <?php echo ($active_tab == 'wpr_tab_settings') ? 'nav-tab-active' : ''; ?>">
```

### ⚪ XSS — `admin/plugin-options.php:262` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/plugin-options.php
+++ b/admin/plugin-options.php
@@ -262 +262 @@
+        // FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
         <a href="?page=wpr-addons&tab=wpr_tab_free_pro" data-title="Settings" class="nav-tab <?php echo ($active_tab == 'wpr_tab_free_pro') ? 'nav-tab-active' : ''; ?>">
```

### ⚪ XSS — `classes/modules/wpr-filter-grid-media.php:433` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -433 +433 @@
+						// FIX: esc_html( $author_id )   /* or esc_attr / wp_kses_post depending on context */
 						echo get_avatar( $author_id, $settings['element_avatar_size'] );
```

### ⚪ XSS — `classes/modules/wpr-grid-helpers.php:1153` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1153 +1153 @@
+						// FIX: esc_html( $author_id )   /* or esc_attr / wp_kses_post depending on context */
 						echo get_avatar( $author_id, $settings['element_avatar_size'] );
```

### ⚪ XSS — `classes/modules/wpr-grid-helpers.php:1291` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1291 +1291 @@
+				// FIX: esc_html( $post_likes )   /* or esc_attr / wp_kses_post depending on context */
 				echo $post_likes->get_button( $post_id, $settings );
```

### ⚪ XSS — `classes/modules/wpr-grid-helpers.php:1338` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1338 +1338 @@
+							// FIX: esc_html( $settings['element_sharing_trigger_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo Utilities::get_wpr_icon( $settings['element_sharing_trigger_icon'], '' );
```

### ⚪ XSS — `classes/modules/wpr-grid-helpers.php:1845` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1845 +1845 @@
+					// FIX: esc_html( $settings['pagination_on_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo Utilities::get_wpr_icon( $settings['pagination_on_icon'], 'left' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ XSS — `classes/modules/wpr-grid-helpers.php:1850` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1850 +1850 @@
+					// FIX: esc_html( $settings['pagination_on_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo Utilities::get_wpr_icon( $settings['pagination_on_icon'], 'left' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ XSS — `classes/modules/wpr-grid-helpers.php:1858` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1858 +1858 @@
+					// FIX: esc_html( $settings['pagination_on_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo Utilities::get_wpr_icon( $settings['pagination_on_icon'], 'right' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ XSS — `classes/modules/wpr-grid-helpers.php:1863` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1863 +1863 @@
+					// FIX: esc_html( $settings['pagination_on_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo Utilities::get_wpr_icon( $settings['pagination_on_icon'], 'right' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ XSS — `classes/modules/wpr-grid-helpers.php:1880` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1880 +1880 @@
+								// FIX: esc_html( $settings['pagination_fl_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 								echo Utilities::get_wpr_icon( $settings['pagination_fl_icon'], 'left' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ XSS — `classes/modules/wpr-grid-helpers.php:1885` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1885 +1885 @@
+								// FIX: esc_html( $settings['pagination_fl_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 								echo Utilities::get_wpr_icon( $settings['pagination_fl_icon'], 'left' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ XSS — `classes/modules/wpr-grid-helpers.php:1894` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1894 +1894 @@
+								// FIX: esc_html( $settings['pagination_pn_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 								echo Utilities::get_wpr_icon( $settings['pagination_pn_icon'], 'left' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ XSS — `classes/modules/wpr-grid-helpers.php:1899` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1899 +1899 @@
+								// FIX: esc_html( $settings['pagination_pn_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 								echo Utilities::get_wpr_icon( $settings['pagination_pn_icon'], 'left' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ XSS — `classes/modules/wpr-grid-helpers.php:1925` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1925 +1925 @@
+								// FIX: esc_html( $settings['pagination_pn_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 								echo Utilities::get_wpr_icon( $settings['pagination_pn_icon'], 'right' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ XSS — `classes/modules/wpr-grid-helpers.php:1930` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1930 +1930 @@
+								// FIX: esc_html( $settings['pagination_pn_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 								echo Utilities::get_wpr_icon( $settings['pagination_pn_icon'], 'right' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ XSS — `classes/modules/wpr-grid-helpers.php:1939` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1939 +1939 @@
+								// FIX: esc_html( $settings['pagination_fl_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 								echo Utilities::get_wpr_icon( $settings['pagination_fl_icon'], 'right' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ XSS — `classes/modules/wpr-grid-helpers.php:1944` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1944 +1944 @@
+								// FIX: esc_html( $settings['pagination_fl_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 								echo Utilities::get_wpr_icon( $settings['pagination_fl_icon'], 'right' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ XSS — `classes/modules/wpr-load-more-instagram-posts.php:202` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-load-more-instagram-posts.php
+++ b/classes/modules/wpr-load-more-instagram-posts.php
@@ -202 +202 @@
+							// FIX: esc_html( $settings['element_sharing_trigger_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo Utilities::get_wpr_icon( $settings['element_sharing_trigger_icon'], '' );
```

### ⚪ XSS — `classes/modules/wpr-woo-grid-helpers.php:1290` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -1290 +1290 @@
+				// FIX: esc_html( $post_likes )   /* or esc_attr / wp_kses_post depending on context */
 				echo $post_likes->get_button( $post_id, $settings );
```

### ⚪ XSS — `classes/modules/wpr-woo-grid-helpers.php:1331` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -1331 +1331 @@
+							// FIX: esc_html( $settings['element_sharing_trigger_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo Utilities::get_wpr_icon( $settings['element_sharing_trigger_icon'], '' );
```

### ⚪ XSS — `classes/modules/wpr-woo-grid-helpers.php:1536` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -1536 +1536 @@
+								// FIX: esc_html( $settings['element_sale_dates_sep'] )   /* or esc_attr / wp_kses_post depending on context */
 								echo $settings['element_sale_dates_sep'];
```

### ⚪ XSS — `classes/modules/wpr-woo-grid-helpers.php:2309` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2309 +2309 @@
+					// FIX: esc_html( $settings['pagination_on_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo Utilities::get_wpr_icon( $settings['pagination_on_icon'], 'left' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ XSS — `classes/modules/wpr-woo-grid-helpers.php:2314` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2314 +2314 @@
+					// FIX: esc_html( $settings['pagination_on_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo Utilities::get_wpr_icon( $settings['pagination_on_icon'], 'left' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ XSS — `classes/modules/wpr-woo-grid-helpers.php:2322` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2322 +2322 @@
+					// FIX: esc_html( $settings['pagination_on_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo Utilities::get_wpr_icon( $settings['pagination_on_icon'], 'right' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ XSS — `classes/modules/wpr-woo-grid-helpers.php:2327` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2327 +2327 @@
+					// FIX: esc_html( $settings['pagination_on_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo Utilities::get_wpr_icon( $settings['pagination_on_icon'], 'right' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ XSS — `classes/modules/wpr-woo-grid-helpers.php:2346` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2346 +2346 @@
+					    		// FIX: esc_html( $settings['pagination_fl_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 					    		echo Utilities::get_wpr_icon( $settings['pagination_fl_icon'], 'left' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ XSS — `classes/modules/wpr-woo-grid-helpers.php:2351` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2351 +2351 @@
+					    		// FIX: esc_html( $settings['pagination_fl_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 					    		echo Utilities::get_wpr_icon( $settings['pagination_fl_icon'], 'left' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ XSS — `classes/modules/wpr-woo-grid-helpers.php:2360` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2360 +2360 @@
+					    		// FIX: esc_html( $settings['pagination_pn_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 					    		echo Utilities::get_wpr_icon( $settings['pagination_pn_icon'], 'left' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ XSS — `classes/modules/wpr-woo-grid-helpers.php:2365` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2365 +2365 @@
+					    		// FIX: esc_html( $settings['pagination_pn_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 					    		echo Utilities::get_wpr_icon( $settings['pagination_pn_icon'], 'left' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ XSS — `classes/modules/wpr-woo-grid-helpers.php:2392` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2392 +2392 @@
+					    		// FIX: esc_html( $settings['pagination_pn_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 					    		echo Utilities::get_wpr_icon( $settings['pagination_pn_icon'], 'right' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ XSS — `classes/modules/wpr-woo-grid-helpers.php:2397` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2397 +2397 @@
+					    		// FIX: esc_html( $settings['pagination_pn_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 					    		echo Utilities::get_wpr_icon( $settings['pagination_pn_icon'], 'right' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ XSS — `classes/modules/wpr-woo-grid-helpers.php:2406` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2406 +2406 @@
+					    		// FIX: esc_html( $settings['pagination_fl_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 					    		echo Utilities::get_wpr_icon( $settings['pagination_fl_icon'], 'right' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ XSS — `classes/modules/wpr-woo-grid-helpers.php:2411` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2411 +2411 @@
+					    		// FIX: esc_html( $settings['pagination_fl_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 					    		echo Utilities::get_wpr_icon( $settings['pagination_fl_icon'], 'right' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/modules/wpr-grid-helpers.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpr_get_dependent_terms`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler get_dependent_terms() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/modules/wpr-post-likes.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpr_likes_init`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax wpr_likes_init() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/woocommerce/wpr-add-remove-from-compare.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:add_to_compare`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler add_to_compare() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpr-addons-js'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/woocommerce/wpr-add-remove-from-compare.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:remove_from_compare`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler remove_from_compare() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpr-addons-js'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/woocommerce/wpr-add-remove-from-compare.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:add_to_compare`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax add_to_compare() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/woocommerce/wpr-add-remove-from-compare.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:remove_from_compare`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax remove_from_compare() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/woocommerce/wpr-add-remove-from-wishlist.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:add_to_wishlist`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler add_to_wishlist() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpr-addons-js'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/woocommerce/wpr-add-remove-from-wishlist.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:remove_from_wishlist`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler remove_from_wishlist() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpr-addons-js'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/woocommerce/wpr-add-remove-from-wishlist.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:add_to_wishlist`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax add_to_wishlist() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/woocommerce/wpr-add-remove-from-wishlist.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:remove_from_wishlist`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax remove_from_wishlist() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/woocommerce/wpr-check-product-in-wc.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:check_product_in_wishlist`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler check_product_in_wishlist() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/woocommerce/wpr-check-product-in-wc.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:check_product_in_compare`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler check_product_in_compare() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/woocommerce/wpr-check-product-in-wc.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:check_product_in_wishlist_grid`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler check_product_in_wishlist_grid() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/woocommerce/wpr-check-product-in-wc.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:check_product_in_compare_grid`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler check_product_in_compare_grid() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/woocommerce/wpr-count-wishlist-compare-items.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:count_wishlist_items`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler count_wishlist_items() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpr-addons-js'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/woocommerce/wpr-count-wishlist-compare-items.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:count_compare_items`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler count_compare_items() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpr-addons-js'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/woocommerce/wpr-update-mini-compare.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:update_mini_compare`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler update_mini_compare() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/woocommerce/wpr-update-mini-wishlist.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:update_mini_wishlist`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler update_mini_wishlist() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpr-addons-js'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/modules/forms/wpr-actions-status.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpr_update_form_action_meta`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler wpr_update_form_action_meta() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpr-addons-js'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/modules/forms/wpr-actions-status.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpr_update_form_action_meta`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpr_update_form_action_meta() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/modules/forms/wpr-file-upload.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpr_addons_upload_file`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler handle_file_upload() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpr-addons-js'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/modules/forms/wpr-file-upload.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpr_addons_upload_file`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_file_upload() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/modules/forms/wpr-submissions-cpt.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpr_form_builder_submissions`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler add_to_submissions() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpr-addons-js'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/modules/forms/wpr-submissions-cpt.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpr_form_builder_submissions`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax add_to_submissions() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `classes/modules/wpr-load-more-tweets.php:381` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-load-more-tweets.php
+++ b/classes/modules/wpr-load-more-tweets.php
@@ -381 +381 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post('https://api.twitter.com/oauth2/token', [
```

### ⚫ SSRF — `classes/modules/wpr-load-more-tweets.php:405` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-load-more-tweets.php
+++ b/classes/modules/wpr-load-more-tweets.php
@@ -405 +405 @@
+            // FIX: wp_http_validate_url( $response[$key] ) + host allowlist before the request
             $response[$key] = wp_remote_get('https://api.twitter.com/1.1/statuses/user_timeline.json?screen_name=' . $value['twitter_feed_account_name'] . '&count='. ($settings['number_of_posts'] + $_POST['next_post_index']) .'&tweet_mode=extended', [
```

### ⚫ SSRF — `classes/utilities.php:1102` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/utilities.php
+++ b/classes/utilities.php
@@ -1102 +1102 @@
+		    // FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		    $response = wp_remote_get( $url, $args );
```

### ⚫ SSRF — `classes/utilities.php:1130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/utilities.php
+++ b/classes/utilities.php
@@ -1130 +1130 @@
+			// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 			$response = wp_remote_get( $url, $args );
```

### ⚫ SSRF — `classes/utilities.php:1138` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/utilities.php
+++ b/classes/utilities.php
@@ -1138 +1138 @@
+				// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 				$response = wp_remote_get( $url, $args );
```

### ⚫ XSS — `freemius/includes/class-freemius.php:25381` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/class-freemius.php
+++ b/freemius/includes/class-freemius.php
@@ -25381 +25381 @@
+            // FIX: esc_html( $tabs_html )   /* or esc_attr / wp_kses_post depending on context */
             echo substr( trim( $tabs_html ), 0, - 6 );
```

### ⚫ XSS — `freemius/templates/contact.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/templates/contact.php
+++ b/freemius/templates/contact.php
@@ -83 +83 @@
+					// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 					src = base_url + '/contact/?<?php echo http_build_query($query_params) ?>#' + encodeURIComponent(document.location.href),
```

### ⚫ XSS — `classes/modules/wpr-ajax-search.php:187` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-ajax-search.php
+++ b/classes/modules/wpr-ajax-search.php
@@ -187 +187 @@
+                                // FIX: esc_html( $_POST['wpr_ajax_search_link_target'] )   /* or esc_attr / wp_kses_post depending on context */
                                 echo '<a class="wpr-ajax-img-wrap" target="' . esc_attr( sanitize_text_field( wp_unslash( $_POST['wpr_ajax_search_link_target'] ) ) ) . '" href="' . esc_url( get_the_permalink() ) . '">' . wp_kses_post( $post_thumb ) . '</a>';
```

### ⚫ XSS — `classes/modules/wpr-ajax-search.php:190` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-ajax-search.php
+++ b/classes/modules/wpr-ajax-search.php
@@ -190 +190 @@
+                                // FIX: esc_html( $_POST['wpr_ajax_search_link_target'] )   /* or esc_attr / wp_kses_post depending on context */
                                 echo '<a class="wpr-ajax-img-wrap" target="' . esc_attr( sanitize_text_field( wp_unslash( $_POST['wpr_ajax_search_link_target'] ) ) ) . '" href="' . esc_url( get_the_permalink() ) . '"><img src="' . esc_url( Utils::get_placeholder_image_src() ) . '" alt=""></a>';
```

### ⚫ XSS — `classes/modules/wpr-ajax-search.php:195` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-ajax-search.php
+++ b/classes/modules/wpr-ajax-search.php
@@ -195 +195 @@
+                            // FIX: esc_html( $_POST['wpr_ajax_search_link_target'] )   /* or esc_attr / wp_kses_post depending on context */
                             <a target="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_POST['wpr_ajax_search_link_target'] ) ) ); ?>" class="wpr-ajax-title" href="<?php echo esc_url( get_the_permalink() ); ?>"><?php the_title(); ?></a>
```

### ⚫ XSS — `classes/modules/wpr-ajax-search.php:198` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-ajax-search.php
+++ b/classes/modules/wpr-ajax-search.php
@@ -198 +198 @@
+                                // FIX: esc_html( $_POST['wpr_ajax_search_link_target'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <p class="wpr-ajax-desc"><a target="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_POST['wpr_ajax_search_link_target'] ) ) ); ?>" href="<?php echo esc_url( get_the_permalink() ); ?>"><?php echo esc_html( wp_trim_words( get_the_content(), (int) sanitize_text_field( wp_unslash( $_POST['wpr_number_of_words'] ) ) ) ); ?></a></p>
```

### ⚫ XSS — `classes/modules/wpr-ajax-search.php:213` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-ajax-search.php
+++ b/classes/modules/wpr-ajax-search.php
@@ -213 +213 @@
+                                // FIX: esc_html( $_POST['wpr_ajax_search_link_target'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <a target="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_POST['wpr_ajax_search_link_target'] ) ) ); ?>" class="wpr-view-result" href="<?php echo esc_url( get_the_permalink() ); ?>"><?php echo esc_html( sanitize_text_field( wp_unslash( $_POST['wpr_view_result_text'] ) ) ); ?></a>
```

### ⚫ XSS — `classes/modules/wpr-ajax-search.php:220` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-ajax-search.php
+++ b/classes/modules/wpr-ajax-search.php
@@ -220 +220 @@
+                            // FIX: esc_html( $_POST['wpr_ajax_search_link_target'] )   /* or esc_attr / wp_kses_post depending on context */
                             echo '<a class="wpr-ajax-img-wrap" target="' . esc_attr( sanitize_text_field( wp_unslash( $_POST['wpr_ajax_search_link_target'] ) ) ) . '" href="' . esc_url( get_the_permalink() ) . '"><img src="' . esc_url( Utils::get_placeholder_image_src() ) . '" alt=""></a>';
```

### ⚫ XSS — `classes/modules/wpr-ajax-search.php:224` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-ajax-search.php
+++ b/classes/modules/wpr-ajax-search.php
@@ -224 +224 @@
+                            // FIX: esc_html( $_POST['wpr_ajax_search_link_target'] )   /* or esc_attr / wp_kses_post depending on context */
                             <a target="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_POST['wpr_ajax_search_link_target'] ) ) ); ?>" class="wpr-ajax-title" href="<?php echo esc_url( get_the_permalink() ); ?>"><?php the_title(); ?></a>
```

### ⚫ XSS — `classes/modules/wpr-ajax-search.php:239` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-ajax-search.php
+++ b/classes/modules/wpr-ajax-search.php
@@ -239 +239 @@
+                // FIX: esc_html( $_POST['wpr_no_results'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<p class="wpr-no-results">' . esc_html( sanitize_text_field( wp_unslash( $_POST['wpr_no_results'] ) ) ) . '</p>';
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:248` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -248 +248 @@
+			// FIX: esc_html( $src )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<img src="'. esc_url( $src ) .'" alt="'. wp_kses_post( $alt ) .'" class="wpr-anim-timing-'. esc_html($settings[ 'image_effects_animation_timing']) .'">';
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:254` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -254 +254 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div class="wpr-grid-media-hover-bg '. esc_attr($this->get_animation_class( $settings, 'overlay' )) .'" data-url="'. esc_url( get_the_permalink( get_the_ID() ) ) .'">';
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:258` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -258 +258 @@
+					// FIX: esc_html( $settings['overlay_image'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<img src="'. esc_url( $settings['overlay_image']['url'] ) .'">';
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:280` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -280 +280 @@
+					// FIX: esc_html( $pointer_item_class )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="' . esc_attr( $pointer_item_class ) . '">';
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:281` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -281 +281 @@
+						// FIX: esc_html( $settings['element_word_count'] )   /* or esc_attr / wp_kses_post depending on context */
 						echo esc_html(wp_trim_words( get_the_title(), $settings['element_word_count'] ));
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:284` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -284 +284 @@
+					// FIX: esc_html( $pointer_item_class )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<a class="' . esc_attr( $pointer_item_class ) . '" href="' . esc_url( get_the_permalink() ) . '">';
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:285` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -285 +285 @@
+						// FIX: esc_html( $settings['element_word_count'] )   /* or esc_attr / wp_kses_post depending on context */
 						echo esc_html(wp_trim_words( get_the_title(), $settings['element_word_count'] ));
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:319` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -319 +319 @@
+				// FIX: esc_html( $settings['element_word_count'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<p>'. esc_html(wp_trim_words( get_the_excerpt(), $settings['element_word_count'] )) .'</p>';
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:331` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -331 +331 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-left">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:359` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -359 +359 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-right">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:373` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -373 +373 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-left">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:401` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -401 +401 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-right">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:416` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -416 +416 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-left">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:452` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -452 +452 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-right">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:465` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -465 +465 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-left">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:468` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -468 +468 @@
+				// FIX: esc_html( $post_likes )   /* or esc_attr / wp_kses_post depending on context */
 				echo wp_kses_post( $post_likes->get_button( $post_id, $settings ) );
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:472` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -472 +472 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-right">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:495` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -495 +495 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-left">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:510` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -510 +510 @@
+							// FIX: esc_html( $settings['element_sharing_trigger_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo wp_kses_post( Utilities::get_wpr_icon( $settings['element_sharing_trigger_icon'], '' ) );
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:529` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -529 +529 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-right">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:600` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -600 +600 @@
+						// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<span class="wpr-grid-extra-text-left">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:604` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -604 +604 @@
+					// FIX: esc_html( $settings['element_extra_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<i class="'. esc_attr( $settings['element_extra_icon']['value'] ) .'"></i>';
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:608` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -608 +608 @@
+						// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<span class="wpr-grid-extra-text-right">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:623` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -623 +623 @@
+		// FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div class="'. esc_attr($class .' '. $settings['element_separator_style']) .'">';
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:648` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -648 +648 @@
+		// FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div class="'. esc_attr($class .' '. $settings['element_tax_style']) .'">';
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:652` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -652 +652 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-left">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:681` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -681 +681 @@
+					// FIX: esc_html( $pointer_item_class )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<a class="' . esc_attr( trim( $pointer_item_class . ' wpr-tax-id-' . $term->term_id ) ) . '" href="' . esc_url( get_term_link( $term->term_id ) ) . '">' . esc_html( $term->name );
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:683` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -683 +683 @@
+							// FIX: esc_html( $settings['element_tax_sep'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<span class="tax-sep">'. esc_html($settings['element_tax_sep']) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:700` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -700 +700 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-right">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-filter-grid-media.php:891` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-filter-grid-media.php
+++ b/classes/modules/wpr-filter-grid-media.php
@@ -891 +891 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<div class="wpr-grid-media-wrap'. esc_attr($this->get_image_effect_class( $settings )) .' ">';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:934` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -934 +934 @@
+			// FIX: esc_html( $src )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div class="wpr-grid-image-wrap" data-src="'. esc_url( $src ) .'" data-img-on-hover="'. esc_attr( $settings['secondary_img_on_hover'] ) .'"  data-src-secondary="'. esc_url( $src2 ) .'">';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:936` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -936 +936 @@
+					// FIX: esc_html( $alt )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<img data-no-lazy="1" src="'. WPR_ADDONS_ASSETS_URL . 'img/icon-256x256.png" alt="'. esc_attr( $alt ) .'" class="wpr-hidden-image wpr-anim-timing-'. esc_attr($settings[ 'image_effects_animation_timing']) .'">';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:938` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -938 +938 @@
+						// FIX: esc_html( $src2 )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<img data-no-lazy="1" src="'. esc_url( $src2 ) . '" alt="'. esc_attr( $alt ) .'" class="wpr-hidden-img wpr-anim-timing-'. esc_attr($settings[ 'image_effects_animation_timing']) .'">';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:941` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -941 +941 @@
+					// FIX: esc_html( $src )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<img data-no-lazy="1" src="'. esc_url( $src ) . '" alt="'. esc_attr( $alt ) .'" class="wpr-anim-timing-'. esc_attr($settings[ 'image_effects_animation_timing']) .'">';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:943` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -943 +943 @@
+						// FIX: esc_html( $src2 )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<img data-no-lazy="1" src="'. esc_url( $src2 ) . '" alt="'. esc_attr( $alt ) .'" class="wpr-hidden-img wpr-anim-timing-'. esc_attr($settings[ 'image_effects_animation_timing']) .'">';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:953` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -953 +953 @@
+		// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div class="wpr-grid-media-hover-bg '. esc_attr(WPR_Grid_Helpers::get_animation_class( $settings, 'overlay' )) .'" data-url="'. esc_attr( $item_url ) .'">'; // changed esc_url to esc_attr (why?)
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:957` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -957 +957 @@
+					// FIX: esc_html( $settings['overlay_image'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<img data-no-lazy="1" src="'. esc_url( $settings['overlay_image']['url'] ) .'">';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:982` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -982 +982 @@
+						// FIX: esc_html( $settings['element_word_count'] )   /* or esc_attr / wp_kses_post depending on context */
 						echo esc_html(wp_trim_words( get_the_title(), $settings['element_word_count'] ));
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1030` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1030 +1030 @@
+					// FIX: esc_html( $the_excerpt )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<p>'. esc_html(wp_trim_words( $the_excerpt, $settings['element_word_count'], $show_dots )) .'</p>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1047` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1047 +1047 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-left">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1079` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1079 +1079 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-right">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1093` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1093 +1093 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-left">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1121` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1121 +1121 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-right">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1136` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1136 +1136 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-left">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1172` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1172 +1172 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-right">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1195` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1195 +1195 @@
+						// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<span class="wpr-grid-extra-text-left">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1229` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1229 +1229 @@
+						// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<span class="wpr-grid-extra-text-right">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1257` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1257 +1257 @@
+				// FIX: esc_html( $settings['element_read_more_text'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<span>'. esc_html( $settings['element_read_more_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1288` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1288 +1288 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-left">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1295` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1295 +1295 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-right">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1323` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1323 +1323 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-left">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1357` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1357 +1357 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-right">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1424` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1424 +1424 @@
+						// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<span class="wpr-grid-extra-text-left">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1428` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1428 +1428 @@
+					// FIX: esc_html( $settings['element_extra_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<i class="'. esc_attr( $settings['element_extra_icon']['value'] ) .'"></i>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1432` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1432 +1432 @@
+						// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<span class="wpr-grid-extra-text-right">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1488` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1488 +1488 @@
+		// FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div class="'. esc_attr($class) .' '. $settings['element_custom_field_style'] .'">';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1499` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1499 +1499 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-left">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1545` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1545 +1545 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-right">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1559` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1559 +1559 @@
+		// FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div class="'. esc_attr($class .' '. $settings['element_separator_style']) .'">';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1584` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1584 +1584 @@
+		// FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div class="'. esc_attr($class .' '. $settings['element_tax_style']) .'">';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1588` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1588 +1588 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-left">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1625` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1625 +1625 @@
+					// FIX: esc_html( $pointer_item_class )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<a class="'. $pointer_item_class .' wpr-tax-id-'. esc_attr($term->term_id) .'" href="'. esc_url( $term_link ) .'">'. esc_html( $term->name );
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1627` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1627 +1627 @@
+							// FIX: esc_html( $settings['element_tax_sep'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<span class="tax-sep">'. esc_html($settings['element_tax_sep']) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1644` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1644 +1644 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-right">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1839` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1839 +1839 @@
+		// FIX: esc_html( $settings['pagination_type'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div class="wpr-grid-pagination elementor-clearfix wpr-grid-pagination-'. esc_attr($settings['pagination_type']) .'" data-pages="'. esc_attr($pages) .'">';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1846` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1846 +1846 @@
+					// FIX: esc_html( $settings['pagination_older_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo esc_html($settings['pagination_older_text']);
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1851` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1851 +1851 @@
+					// FIX: esc_html( $settings['pagination_older_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo esc_html($settings['pagination_older_text']);
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1857` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1857 +1857 @@
+					// FIX: esc_html( $settings['pagination_newer_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo esc_html($settings['pagination_newer_text']);
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1862` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1862 +1862 @@
+					// FIX: esc_html( $settings['pagination_newer_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo esc_html($settings['pagination_newer_text']);
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1881` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1881 +1881 @@
+								// FIX: esc_html( $settings['pagination_first_text'] )   /* or esc_attr / wp_kses_post depending on context */
 								echo '<span>'. esc_html($settings['pagination_first_text']) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1886` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1886 +1886 @@
+								// FIX: esc_html( $settings['pagination_first_text'] )   /* or esc_attr / wp_kses_post depending on context */
 								echo '<span>'. esc_html($settings['pagination_first_text']) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1895` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1895 +1895 @@
+								// FIX: esc_html( $settings['pagination_prev_text'] )   /* or esc_attr / wp_kses_post depending on context */
 								echo '<span>'. esc_html($settings['pagination_prev_text']) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1900` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1900 +1900 @@
+								// FIX: esc_html( $settings['pagination_prev_text'] )   /* or esc_attr / wp_kses_post depending on context */
 								echo '<span>'. esc_html($settings['pagination_prev_text']) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1924` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1924 +1924 @@
+								// FIX: esc_html( $settings['pagination_next_text'] )   /* or esc_attr / wp_kses_post depending on context */
 								echo '<span>'. esc_html($settings['pagination_next_text']) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1929` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1929 +1929 @@
+								// FIX: esc_html( $settings['pagination_next_text'] )   /* or esc_attr / wp_kses_post depending on context */
 								echo '<span>'. esc_html($settings['pagination_next_text']) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1938` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1938 +1938 @@
+								// FIX: esc_html( $settings['pagination_last_text'] )   /* or esc_attr / wp_kses_post depending on context */
 								echo '<span>'. esc_html($settings['pagination_last_text']) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1943` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1943 +1943 @@
+								// FIX: esc_html( $settings['pagination_last_text'] )   /* or esc_attr / wp_kses_post depending on context */
 								echo '<span>'. esc_html($settings['pagination_last_text']) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:1956` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -1956 +1956 @@
+				// FIX: esc_html( $settings['pagination_load_more_text'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo esc_html($settings['pagination_load_more_text']);
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:2014` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -2014 +2014 @@
+			// FIX: esc_html( $settings['pagination_finish_text'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<p class="wpr-pagination-finish">'. esc_html($settings['pagination_finish_text']) .'</p>';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:2131` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -2131 +2131 @@
+					// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<div class="wpr-grid-media-wrap' . esc_attr(WPR_Grid_Helpers::get_image_effect_class($settings)) . '" data-overlay-link="' . esc_attr($settings['overlay_post_link']) . '">';
```

### ⚫ XSS — `classes/modules/wpr-grid-helpers.php:2163` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-grid-helpers.php
+++ b/classes/modules/wpr-grid-helpers.php
@@ -2163 +2163 @@
+				// FIX: esc_html( $settings['query_not_found_text'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<h2>'. esc_html($settings['query_not_found_text']) .'</h2>';
```

### ⚫ XSS — `classes/modules/wpr-load-more-instagram-posts.php:85` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-load-more-instagram-posts.php
+++ b/classes/modules/wpr-load-more-instagram-posts.php
@@ -85 +85 @@
+				// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<figcaption class="wpr-insta-feed-caption"><span>'. esc_html(wp_trim_words($result->caption, $settings['element_word_count'])) .'</span></figcaption>';
```

### ⚫ XSS — `classes/modules/wpr-load-more-instagram-posts.php:96` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-load-more-instagram-posts.php
+++ b/classes/modules/wpr-load-more-instagram-posts.php
@@ -96 +96 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-insta-feed-extra-text-left">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-load-more-instagram-posts.php:100` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-load-more-instagram-posts.php
+++ b/classes/modules/wpr-load-more-instagram-posts.php
@@ -100 +100 @@
+					// FIX: esc_html( $settings['element_extra_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<i class="wpr-insta-feed-extra-icon-left '. esc_attr( $settings['element_extra_icon']['value'] ) .'"></i>';
```

### ⚫ XSS — `classes/modules/wpr-load-more-instagram-posts.php:112` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-load-more-instagram-posts.php
+++ b/classes/modules/wpr-load-more-instagram-posts.php
@@ -112 +112 @@
+					// FIX: esc_html( $settings['element_extra_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<i class="wpr-insta-feed-extra-icon-right '. esc_attr( $settings['element_extra_icon']['value'] ) .'"></i>';
```

### ⚫ XSS — `classes/modules/wpr-load-more-instagram-posts.php:116` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-load-more-instagram-posts.php
+++ b/classes/modules/wpr-load-more-instagram-posts.php
@@ -116 +116 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-insta-feed-extra-text-right">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-load-more-instagram-posts.php:150` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-load-more-instagram-posts.php
+++ b/classes/modules/wpr-load-more-instagram-posts.php
@@ -150 +150 @@
+						// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<span class="wpr-insta-feed-extra-text-left">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-load-more-instagram-posts.php:154` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-load-more-instagram-posts.php
+++ b/classes/modules/wpr-load-more-instagram-posts.php
@@ -154 +154 @@
+					// FIX: esc_html( $settings['element_extra_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<i class="'. esc_attr( $settings['element_extra_icon']['value'] ) .'"></i>';
```

### ⚫ XSS — `classes/modules/wpr-load-more-instagram-posts.php:158` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-load-more-instagram-posts.php
+++ b/classes/modules/wpr-load-more-instagram-posts.php
@@ -158 +158 @@
+						// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<span class="wpr-insta-feed-extra-text-right">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-load-more-instagram-posts.php:187` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-load-more-instagram-posts.php
+++ b/classes/modules/wpr-load-more-instagram-posts.php
@@ -187 +187 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-insta-feed-extra-text-left">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-load-more-instagram-posts.php:221` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-load-more-instagram-posts.php
+++ b/classes/modules/wpr-load-more-instagram-posts.php
@@ -221 +221 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-insta-feed-extra-text-right">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-load-more-instagram-posts.php:403` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-load-more-instagram-posts.php
+++ b/classes/modules/wpr-load-more-instagram-posts.php
@@ -403 +403 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div class="wpr-insta-feed-media-hover-bg '. esc_attr($this->get_animation_class( $settings, 'overlay' )) .'" data-url="'. esc_url( $result->permalink ) .'" data-target="'. esc_attr( $target ) .'">';
```

### ⚫ XSS — `classes/modules/wpr-load-more-instagram-posts.php:449` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-load-more-instagram-posts.php
+++ b/classes/modules/wpr-load-more-instagram-posts.php
@@ -449 +449 @@
+                    // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                     <div class="wpr-insta-feed-media-wrap <?php echo esc_attr($this->get_image_effect_class( $settings )) ?>" data-overlay-link="<?php echo esc_attr( $settings['overlay_post_link'] ) ?>">
```

### ⚫ XSS — `classes/modules/wpr-load-more-tweets.php:121` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-load-more-tweets.php
+++ b/classes/modules/wpr-load-more-tweets.php
@@ -121 +121 @@
+              // FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
               echo '<span class="wpr-twitter-feed-extra-text-left">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-load-more-tweets.php:125` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-load-more-tweets.php
+++ b/classes/modules/wpr-load-more-tweets.php
@@ -125 +125 @@
+            // FIX: esc_html( $settings['element_extra_icon'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<i class="'. esc_attr( $settings['element_extra_icon']['value'] ) .'"></i>';
```

### ⚫ XSS — `classes/modules/wpr-load-more-tweets.php:129` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-load-more-tweets.php
+++ b/classes/modules/wpr-load-more-tweets.php
@@ -129 +129 @@
+              // FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
               echo '<span class="wpr-twitter-feed-extra-text-right">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:894` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -894 +894 @@
+			// FIX: esc_html( $src )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div class="wpr-grid-image-wrap" data-src="'. esc_url( $src ) .'"  data-img-on-hover="'. esc_attr( $settings['secondary_img_on_hover'] ) .'" data-src-secondary="'. esc_url( $src2 ) .'" data-has-video="'. esc_attr( $has_video ? 'yes' : '' ) .'">';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:895` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -895 +895 @@
+				// FIX: esc_html( $src )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<img src="'. esc_url( $src ) .'" alt="'. esc_attr( $alt ) .'" class="wpr-anim-timing-'. esc_attr($settings[ 'image_effects_animation_timing']) .'">';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:897` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -897 +897 @@
+					// FIX: esc_html( $src2 )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<img src="'. esc_url( $src2 ) . '" alt="'. esc_attr( $alt ) .'" class="wpr-hidden-img wpr-anim-timing-'. esc_attr($settings[ 'image_effects_animation_timing']) .'">';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:1094` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -1094 +1094 @@
+		// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div class="wpr-grid-media-hover-bg '. esc_attr(WPR_Woo_Grid_Helpers::get_animation_class( $settings, 'overlay' )) .'" data-url="'. esc_url( get_the_permalink( get_the_ID() ) ) .'">';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:1098` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -1098 +1098 @@
+					// FIX: esc_html( $settings['overlay_image'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<img data-no-lazy="1" src="'. esc_url( $settings['overlay_image']['url'] ) .'">';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:1122` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -1122 +1122 @@
+					// FIX: esc_html( $settings['element_word_count'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo esc_html(wp_trim_words( get_the_title(), $settings['element_word_count'] ));
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:1141` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -1141 +1141 @@
+			  // FIX: esc_html( $settings['element_word_count'] )   /* or esc_attr / wp_kses_post depending on context */
 			  echo '<p>'. esc_html(wp_trim_words( get_the_excerpt(), $settings['element_word_count'] )) .'</p>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:1144` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -1144 +1144 @@
+			  // FIX: esc_html( $settings['element_letter_count'] )   /* or esc_attr / wp_kses_post depending on context */
 			  echo '<p>'. esc_html(implode('', array_slice( str_split(get_the_excerpt()), 0, $settings['element_letter_count'] ))) .'...' .'</p>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:1169` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -1169 +1169 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-left">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:1191` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -1191 +1191 @@
+					// FIX: esc_html( $pointer_item_class )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<a '. $pointer_item_class .' href="'. esc_url( $term_link ) .'">'. esc_html( $term->name );
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:1193` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -1193 +1193 @@
+							// FIX: esc_html( $settings['element_tax_sep'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<span class="tax-sep">'. esc_html($settings['element_tax_sep']) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:1210` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -1210 +1210 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-right">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:1233` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -1233 +1233 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-left">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:1255` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -1255 +1255 @@
+					// FIX: esc_html( $pointer_item_class )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<a '. $pointer_item_class .' href="'. esc_url( $term_link ) .'">'. esc_html( $term->name );
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:1257` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -1257 +1257 @@
+							// FIX: esc_html( $settings['element_tax_sep'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<span class="tax-sep">'. esc_html($settings['element_tax_sep']) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:1274` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -1274 +1274 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-right">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:1287` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -1287 +1287 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-left">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:1294` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -1294 +1294 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-right">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:1316` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -1316 +1316 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-left">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:1350` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -1350 +1350 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-right">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:1417` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -1417 +1417 @@
+						// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<span class="wpr-grid-extra-text-left">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:1421` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -1421 +1421 @@
+					// FIX: esc_html( $settings['element_extra_icon'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<i class="'. esc_attr( $settings['element_extra_icon']['value'] ) .'"></i>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:1425` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -1425 +1425 @@
+						// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<span class="wpr-grid-extra-text-right">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:1440` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -1440 +1440 @@
+		// FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div class="'. esc_attr($class .' '. $settings['element_separator_style']) .'">';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:1526` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -1526 +1526 @@
+							// FIX: esc_html( $settings['element_sale_starts_text'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<span class="wpr-grid-extra-text-left">'. esc_html( $settings['element_sale_starts_text'] ) .'</span> ';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:1546` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -1546 +1546 @@
+							// FIX: esc_html( $settings['element_sale_ends_text'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<span class="wpr-grid-extra-text-left">'. esc_html( $settings['element_sale_ends_text'] ) .'</span> ';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:1972` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -1972 +1972 @@
+				// FIX: esc_html( $settings['element_read_more_text'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<span>'. esc_html( $settings['element_read_more_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:2036` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2036 +2036 @@
+		// FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div class="'. esc_attr($class) .' '. $settings['element_custom_field_style'] .'">';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:2047` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2047 +2047 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-left">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:2091` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2091 +2091 @@
+					// FIX: esc_html( $settings['element_extra_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<span class="wpr-grid-extra-text-right">'. esc_html( $settings['element_extra_text'] ) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:2303` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2303 +2303 @@
+		// FIX: esc_html( $settings['pagination_type'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div class="wpr-grid-pagination elementor-clearfix wpr-grid-pagination-'. esc_attr($settings['pagination_type']) .'" data-pages="'. esc_attr($pages) .'">';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:2310` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2310 +2310 @@
+					// FIX: esc_html( $settings['pagination_older_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo esc_html($settings['pagination_older_text']);
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:2315` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2315 +2315 @@
+					// FIX: esc_html( $settings['pagination_older_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo esc_html($settings['pagination_older_text']);
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:2321` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2321 +2321 @@
+					// FIX: esc_html( $settings['pagination_newer_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo esc_html($settings['pagination_newer_text']);
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:2326` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2326 +2326 @@
+					// FIX: esc_html( $settings['pagination_newer_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo esc_html($settings['pagination_newer_text']);
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:2347` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2347 +2347 @@
+					    		// FIX: esc_html( $settings['pagination_first_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					    		echo '<span>'. esc_html($settings['pagination_first_text']) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:2352` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2352 +2352 @@
+					    		// FIX: esc_html( $settings['pagination_first_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					    		echo '<span>'. esc_html($settings['pagination_first_text']) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:2361` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2361 +2361 @@
+					    		// FIX: esc_html( $settings['pagination_prev_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					    		echo '<span>'. esc_html($settings['pagination_prev_text']) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:2366` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2366 +2366 @@
+					    		// FIX: esc_html( $settings['pagination_prev_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					    		echo '<span>'. esc_html($settings['pagination_prev_text']) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:2391` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2391 +2391 @@
+					    		// FIX: esc_html( $settings['pagination_next_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					    		echo '<span>'. esc_html($settings['pagination_next_text']) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:2396` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2396 +2396 @@
+					    		// FIX: esc_html( $settings['pagination_next_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					    		echo '<span>'. esc_html($settings['pagination_next_text']) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:2405` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2405 +2405 @@
+					    		// FIX: esc_html( $settings['pagination_last_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					    		echo '<span>'. esc_html($settings['pagination_last_text']) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:2410` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2410 +2410 @@
+					    		// FIX: esc_html( $settings['pagination_last_text'] )   /* or esc_attr / wp_kses_post depending on context */
 					    		echo '<span>'. esc_html($settings['pagination_last_text']) .'</span>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:2425` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2425 +2425 @@
+				// FIX: esc_html( $settings['pagination_load_more_text'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo esc_html($settings['pagination_load_more_text']);
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:2483` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2483 +2483 @@
+			// FIX: esc_html( $settings['pagination_finish_text'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<p class="wpr-pagination-finish">'. esc_html($settings['pagination_finish_text']) .'</p>';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:2570` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2570 +2570 @@
+				// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<div class="wpr-grid-media-wrap'. esc_attr(WPR_Woo_Grid_Helpers::get_image_effect_class( $settings )) .' " data-overlay-link="'. esc_attr( $settings['overlay_post_link'] ) .'">';
```

### ⚫ XSS — `classes/modules/wpr-woo-grid-helpers.php:2604` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/wpr-woo-grid-helpers.php
+++ b/classes/modules/wpr-woo-grid-helpers.php
@@ -2604 +2604 @@
+				// FIX: esc_html( $settings['query_not_found_text'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<h2>'. esc_html($settings['query_not_found_text']) .'</h2>';
```

---

```
======================================
Round Summary

Target:          royal-elementor-addons
Version:         1.7.1064
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      67  FalsePositives(x-verified): 158
Root Cause:      echo ''. $get_elementor_content; // phpcs:ignore WordPress.Security.EscapeOutput
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

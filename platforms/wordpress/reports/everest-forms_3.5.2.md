# Vulnerability Scan Report — `everest-forms` v3.5.2

- Generated: 2026-07-24 12:32:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `81c4891718e07ed79999e9cd51013803cc71bb0a8ba3188c7d0da467494613a9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 10 |
| ⚫ likely_false_positive | 12 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/admin/class-evf-admin-import-export.php:93` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-evf-admin-import-export.php
+++ b/includes/admin/class-evf-admin-import-export.php
@@ -93 +93 @@
+				// FIX: use an allowlist; validate_file($all_form_data) and restrict to a known base dir
 				$all_form_data  = json_decode( file_get_contents( $_FILES['jsonfile']['tmp_name'] ) ); // @codingStandardsIgnoreLine
```

### 🟢 RCE — `includes/abstracts/class-evf-settings-api.php:138` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/class-evf-settings-api.php
+++ b/includes/abstracts/class-evf-settings-api.php
@@ -138 +138 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $field['sanitize_callback'] ) + allowlist
 return call_user_func( $field['sanitize_callback'], $value );
```

### 🟢 FILE_UPLOAD — `includes/class-evf-ajax.php:1888` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $csv_data)]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/class-evf-ajax.php
+++ b/includes/class-evf-ajax.php
@@ -1888 +1888 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $upload_file = move_uploaded_file( $csv_file, $csv_url );
```

### ⚪ XSS — `addons/StyleCustomizer/includes/views/scss.php:154` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/addons/StyleCustomizer/includes/views/scss.php
+++ b/addons/StyleCustomizer/includes/views/scss.php
@@ -154 +154 @@
+// FIX: esc_html( $field_label_font_color )   /* or esc_attr / wp_kses_post depending on context */
 $field_label_font_color : <?php echo isset( $values['color_palette'][ $palette_key ]['field_label'] ) ? evf_clean( $values['color_palette'][ $palette_key ]['field_label'] ) : ''; ?>;
```

### ⚪ XSS — `addons/StyleCustomizer/includes/views/scss.php:160` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/addons/StyleCustomizer/includes/views/scss.php
+++ b/addons/StyleCustomizer/includes/views/scss.php
@@ -160 +160 @@
+// FIX: esc_html( $field_sublabel_font_color )   /* or esc_attr / wp_kses_post depending on context */
 $field_sublabel_font_color: <?php echo isset( $values['color_palette'][ $palette_key ]['field_sublabel'] ) ? evf_clean( $values['color_palette'][ $palette_key ]['field_sublabel'] ) : ''; ?>;
```

### ⚪ XSS — `addons/StyleCustomizer/includes/views/scss.php:202` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/addons/StyleCustomizer/includes/views/scss.php
+++ b/addons/StyleCustomizer/includes/views/scss.php
@@ -202 +202 @@
+// FIX: esc_html( $button_font_color )   /* or esc_attr / wp_kses_post depending on context */
 $button_font_color: <?php echo isset( $values['color_palette'][ $palette_key ]['button_text'] ) ? evf_clean( $values['color_palette'][ $palette_key ]['button_text'] ) : ''; ?>;
```

### ⚪ XSS — `addons/StyleCustomizer/includes/views/scss.php:209` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/addons/StyleCustomizer/includes/views/scss.php
+++ b/addons/StyleCustomizer/includes/views/scss.php
@@ -209 +209 @@
+// FIX: esc_html( $button_background_color )   /* or esc_attr / wp_kses_post depending on context */
 $button_background_color: <?php echo isset( $values['color_palette'][ $palette_key ]['button_background'] ) ? evf_clean( $values['color_palette'][ $palette_key ]['button_background'] ) : ''; ?>;
```

### ⚪ XSS — `addons/StyleCustomizer/includes/views/scss.php:268` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/addons/StyleCustomizer/includes/views/scss.php
+++ b/addons/StyleCustomizer/includes/views/scss.php
@@ -268 +268 @@
+				// FIX: esc_html( $values['color_palette'] )   /* or esc_attr / wp_kses_post depending on context */
 				background-color: <?php echo evf_clean( $values['color_palette'][ $palette_key ]['form_background'] ); ?>;
```

### ⚪ XSS — `addons/StyleCustomizer/includes/views/scss.php:374` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/addons/StyleCustomizer/includes/views/scss.php
+++ b/addons/StyleCustomizer/includes/views/scss.php
@@ -374 +374 @@
+					// FIX: esc_html( $values['color_palette'] )   /* or esc_attr / wp_kses_post depending on context */
 					background-color: <?php echo evf_clean( $values['color_palette'][ $palette_key ]['field_background'] ); ?>;
```

### ⚪ LFI — `includes/abstracts/class-evf-form-fields-upload.php:304` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/class-evf-form-fields-upload.php
+++ b/includes/abstracts/class-evf-form-fields-upload.php
@@ -304 +304 @@
+			// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 			$content  = file_get_contents( $path );
```

### ⚪ DESERIALIZE — `includes/abstracts/class-evf-form-fields-upload.php:926` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/class-evf-form-fields-upload.php
+++ b/includes/abstracts/class-evf-form-fields-upload.php
@@ -926 +926 @@
+			// FIX: json_decode($value) OR unserialize($value, ['allowed_classes' => false])
 			$value = maybe_unserialize( $field_val );
```

### ⚪ XSS — `includes/admin/views/html-admin-page-entries-view.php:87` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/html-admin-page-entries-view.php
+++ b/includes/admin/views/html-admin-page-entries-view.php
@@ -87 +87 @@
+							// FIX: esc_html( $hide_empty )   /* or esc_attr / wp_kses_post depending on context */
 							class="evf-toggle-empty everest-forms-empty-field-toggle password_preview dashicons <?php echo $hide_empty ? 'dashicons-hidden' : 'dashicons-visibility'; ?>"
```

### ⚪ XSS — `includes/admin/views/html-admin-page-entries-view.php:90` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/html-admin-page-entries-view.php
+++ b/includes/admin/views/html-admin-page-entries-view.php
@@ -90 +90 @@
+							// FIX: esc_html( $hide_empty )   /* or esc_attr / wp_kses_post depending on context */
 							echo $hide_empty
```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/StyleCustomizer/includes/class-evf-style-customizer-ajax.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:save_template`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_template() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/StyleCustomizer/includes/class-evf-style-customizer-ajax.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:delete_template`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax delete_template() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/StyleCustomizer/includes/class-evf-style-customizer-ajax.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:save_custom_color_palette`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax evf_save_custom_color_palette() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/builder/class-evf-builder-settings.php:93` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/builder/class-evf-builder-settings.php
+++ b/includes/admin/builder/class-evf-builder-settings.php
@@ -93 +93 @@
+			// FIX: esc_html( $_GET['form_id'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo isset( $_GET['form_id'] ) ? absint( sanitize_text_field( wp_unslash( $_GET['form_id'] ) ) ) : 0; // phpcs:ignore WordPress.Security.NonceVerification
```

### ⚫ XSS — `includes/admin/class-evf-admin-entries.php:130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-evf-admin-entries.php
+++ b/includes/admin/class-evf-admin-entries.php
@@ -130 +130 @@
+					// FIX: esc_html( $_REQUEST['form_id'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="form_id" value="<?php echo absint( $_REQUEST['form_id'] ); // phpcs:ignore WordPress.Security.NonceVerification ?>" />
```

### ⚫ XSS — `includes/admin/class-evf-admin-entries.php:134` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-evf-admin-entries.php
+++ b/includes/admin/class-evf-admin-entries.php
@@ -134 +134 @@
+					// FIX: esc_html( $_REQUEST['status'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="status" value="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['status'] ) ) ); // phpcs:ignore WordPress.Security.NonceVerification ?>" />
```

### ⚫ XSS — `includes/admin/class-evf-admin-forms-table-list.php:810` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-evf-admin-forms-table-list.php
+++ b/includes/admin/class-evf-admin-forms-table-list.php
@@ -810 +810 @@
+				// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="<?php echo esc_attr( $id ); ?>" <?php echo in_array( $id, $selected_tags ) ? 'selected' : ''; ?>><?php echo esc_html( $tag ); ?></option>
```

### ⚫ XSS — `includes/admin/class-evf-admin-forms-table-list.php:858` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-evf-admin-forms-table-list.php
+++ b/includes/admin/class-evf-admin-forms-table-list.php
@@ -858 +858 @@
+						// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="<?php echo esc_attr( $id ); ?>" <?php echo in_array( $id, $form_ids ) ? 'selected' : ''; ?>><?php echo esc_html( $form_title ); ?></option>
```

### ⚫ XSS — `includes/admin/class-evf-base-list-table.php:516` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-evf-base-list-table.php
+++ b/includes/admin/class-evf-base-list-table.php
@@ -516 +516 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['orderby'] ) ) ) . '" />';
```

### ⚫ XSS — `includes/admin/class-evf-base-list-table.php:519` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-evf-base-list-table.php
+++ b/includes/admin/class-evf-base-list-table.php
@@ -519 +519 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['order'] ) ) ) . '" />';
```

### ⚫ XSS — `includes/admin/views/html-admin-page-builder.php:109` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/html-admin-page-builder.php
+++ b/includes/admin/views/html-admin-page-builder.php
@@ -109 +109 @@
+				// FIX: esc_html( $_GET['form_id'] )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="everest-forms-btn everest-forms-show-entries-btn" href="<?php echo esc_url( admin_url( 'admin.php?page=evf-entries&form_id=' . absint( $_GET['form_id'] ) ) ); ?>" rel="bookmark" target="_blank">
```

### ⚫ XSS — `includes/admin/views/html-admin-page-builder.php:121` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/html-admin-page-builder.php
+++ b/includes/admin/views/html-admin-page-builder.php
@@ -121 +121 @@
+					// FIX: esc_html( $_GET['form_id'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" class="large-text code" onfocus="this.select();" value="<?php printf( esc_html( '[everest_form id="%s"]' ), isset( $_GET['form_id'] ) ? absint( sanitize_text_field( wp_unslash( $_GET['form_id'] ) ) ) : 0 ); // phpcs:ignore WordPress.Security.NonceVerification ?>" id="evf-form-shortcode" readonly="readonly" />
```

### ⚫ XSS — `includes/admin/views/html-admin-page-builder.php:130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/html-admin-page-builder.php
+++ b/includes/admin/views/html-admin-page-builder.php
@@ -130 +130 @@
+				// FIX: esc_html( $_GET['form_id'] )   /* or esc_attr / wp_kses_post depending on context */
 				<button name="embed_form" data-form_id="<?php echo esc_html( isset( $_GET['form_id'] ) ? absint( sanitize_text_field( wp_unslash( $_GET['form_id'] ) ) ) : 0 ); ?>" class="everest-forms-btn everest-forms-embed-button" type="button" value="<?php esc_attr_e( 'Embed', 'everest-forms' ); ?>"><?php esc_html_e( 'Embed', 'everest-forms' ); ?></button>
```

### ⚫ XSS — `includes/admin/views/html-admin-page-entries-view.php:88` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/html-admin-page-entries-view.php
+++ b/includes/admin/views/html-admin-page-entries-view.php
@@ -88 +88 @@
+							// FIX: esc_html( $hide_empty )   /* or esc_attr / wp_kses_post depending on context */
 							title="<?php echo $hide_empty ? esc_attr__( 'Show empty fields', 'everest-forms' ) : esc_attr__( 'Hide empty fields', 'everest-forms' ); ?>">
```

### ⚫ XSS — `includes/evf-core-functions.php:500` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/evf-core-functions.php
+++ b/includes/evf-core-functions.php
@@ -500 +500 @@
+	// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 	echo '<small class="evf-admin-breadcrumb"><a href="' . esc_url($url) . '" aria-label="' . esc_attr($label) . '">&#x2934;</a></small>';
```

---

```
======================================
Round Summary

Target:          everest-forms
Version:         3.5.2
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      16  FalsePositives(x-verified): 12
Root Cause:      $all_form_data  = json_decode( file_get_contents( $_FILES['jsonfile']['tmp_name'
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

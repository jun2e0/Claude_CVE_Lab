# Vulnerability Scan Report — `conversational-forms` v1.4.7

- Generated: 2026-07-29 04:36:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `870edebb37efc08c8e4356d9fec7e45e77b62e9a0342041c2efa863eb67949d0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 4 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 5 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 21 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/custom_field_class.php:64` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/custom_field_class.php
+++ b/includes/custom_field_class.php
@@ -64 +64 @@
+	// FIX: esc_html( $defaults['email'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo get_avatar( Qcformbuilder_Forms::do_magic_tags( $defaults['email'] ), (int) $defaults['size'], $defaults['generator']);
```

### 🟡 XSS — `classes/core.php:3753` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/core.php
+++ b/classes/core.php
@@ -3753 +3753 @@
+// FIX: esc_html( $atts )   /* or esc_attr / wp_kses_post depending on context */
 echo self::render_form($atts); //use $atts not form in case of entry edit
```

### 🟡 XSS — `fields/dropdown/field.php:19` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/fields/dropdown/field.php
+++ b/fields/dropdown/field.php
@@ -19 +19 @@
+// FIX: esc_html( $attr_string )   /* or esc_attr / wp_kses_post depending on context */
 <select <?php echo $attr_string . ' ' . $field_required . ' ' . $field_structure['aria']; ?> >
```

### 🟡 DESERIALIZE — `qcformbuilder-core.php:336` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/qcformbuilder-core.php
+++ b/qcformbuilder-core.php
@@ -336 +336 @@
+// FIX: json_decode($form) OR unserialize($form, ['allowed_classes' => false])
 $form = unserialize($result->config);
```

### 🟡 DESERIALIZE — `qcformbuilder-core.php:393` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/qcformbuilder-core.php
+++ b/qcformbuilder-core.php
@@ -393 +393 @@
+// FIX: json_decode($form) OR unserialize($form, ['allowed_classes' => false])
 $form = unserialize($result->config);
```

### 🟢 FILE_UPLOAD — `classes/files.php:89` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $field/$upload)]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/classes/files.php
+++ b/classes/files.php
@@ -89 +89 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $media_id = wp_insert_attachment( $media_item, $upload['file'] );
```

### 🟢 RCE — `includes/field_processors.php:147` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $field/$form)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/field_processors.php
+++ b/includes/field_processors.php
@@ -147 +147 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $upload ) + allowlist
 $upload = call_user_func( $uploader, $file, $upload_args );
```

### 🔵 FILE_UPLOAD — `classes/admin.php:1297` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/admin.php
+++ b/classes/admin.php
@@ -1297 +1297 @@
+					// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 					if ( move_uploaded_file( $temp_name, $location ) ) {
```

### 🔵 LFI — `classes/admin.php:1298` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/admin.php
+++ b/classes/admin.php
@@ -1298 +1298 @@
+						// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 						$data = json_decode( file_get_contents($location ), true  );
```

### 🔵 RCE — `classes/core.php:3408` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/core.php
+++ b/classes/core.php
@@ -3408 +3408 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $hasmeta ) + allowlist
 					$hasmeta = call_user_func_array($process['processor'], array($config, $form, $process_id));
```

### 🔵 XSS — `ui/entries.php:24` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/ui/entries.php
+++ b/ui/entries.php
@@ -24 +24 @@
+	// FIX: esc_html( $form )   /* or esc_attr / wp_kses_post depending on context */
 	echo Qcformbuilder_Forms_Entry_Viewer::form_entry_viewer_2( $form );
```

### 🔵 XSS — `ui/entries.php:28` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/ui/entries.php
+++ b/ui/entries.php
@@ -28 +28 @@
+	// FIX: esc_html( $form[ 'ID' ] )   /* or esc_attr / wp_kses_post depending on context */
 	<?php echo Qcformbuilder_Forms_Entry_Viewer::entry_trigger( $form[ 'ID' ] ); ?>
```

### 🟣 BROKEN_ACCESS_CONTROL — `qcformbuilder-core.php:350` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpbot_capture_form_value`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler wpbot_capture_form_value() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `qcformbuilder-core.php:349` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpbot_capture_form_value`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax wpbot_capture_form_value() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/admin.php:137` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:save_wfb_setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_wfb_setting() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `classes/admin.php:1394` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/admin.php
+++ b/classes/admin.php
@@ -1394 +1394 @@
+				// FIX: use an allowlist; validate_file($structure) and restrict to a known base dir
 				$structure .= "/**\r\n * Filter form request to include form structure to be rendered\r\n *\r\n * @since 1.3.1\r\n *\r\n * @param \$form array form structure\r\n */\r\n";
```

### ⚫ XSS — `classes/admin.php:409` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/admin.php
+++ b/classes/admin.php
@@ -409 +409 @@
+			// FIX: esc_html( $form )   /* or esc_attr / wp_kses_post depending on context */
 			echo esc_html( Qcformbuilder_Forms::render_form( $form ) );
```

### ⚫ HEADER_INJECTION — `classes/admin.php:1352` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/admin.php
+++ b/classes/admin.php
@@ -1352 +1352 @@
+				// FIX: strip CR/LF and sanitize before header( $form['name'] )
 				header("Content-Disposition: attachment; filename=\"" . sanitize_file_name( strtolower( $form['name'] ) ) . "-export.json\";" );
```

### ⚫ XSS — `classes/admin.php:1353` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/admin.php
+++ b/classes/admin.php
@@ -1353 +1353 @@
+				// FIX: esc_html( $form )   /* or esc_attr / wp_kses_post depending on context */
 				echo json_encode($form);
```

### ⚫ XSS — `classes/admin.php:1364` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/admin.php
+++ b/classes/admin.php
@@ -1364 +1364 @@
+				// FIX: esc_html( $form['name'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo "/**\r\n * Qcformbuilder Forms - PHP Export \r\n * " . esc_attr( $form['name'] ) . " \r\n * @see https://quantumcloud.com/doc/exporting-qcformbuilder-forms/ \r\n * @version    " . esc_attr( WFBCORE_VER ) . "\r\n * @license   GPL-2.0+\r\n * \r\n */\r\n\r\n\r\n";
```

### ⚫ HEADER_INJECTION — `classes/admin.php:1501` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/admin.php
+++ b/classes/admin.php
@@ -1501 +1501 @@
+			// FIX: strip CR/LF and sanitize before header( $form['name'] )
 			header("Content-Disposition: attachment; filename=\"" . sanitize_file_name( $form['name'] ) . ".$file_type\";" );
```

### ⚫ SQLI — `classes/core.php:2410` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/core.php
+++ b/classes/core.php
@@ -2410 +2410 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $entry )   /* never interpolate raw */
 				$entry = $wpdb->get_results($wpdb->prepare(
```

### ⚫ SQLI — `classes/core.php:2626` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/core.php
+++ b/classes/core.php
@@ -2626 +2626 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $entry )   /* never interpolate raw */
 		$entry = $wpdb->get_row($wpdb->prepare("SELECT * FROM `" . $wpdb->prefix . "wfb_form_entries` WHERE `id` = %d",
```

### ⚫ SQLI — `classes/core.php:2662` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/core.php
+++ b/classes/core.php
@@ -2662 +2662 @@
-		$entry_meta_data = $wpdb->get_results($wpdb->prepare("SELECT * FROM `" . $wpdb->prefix . "wfb_form_entry_meta` WHERE `entry_id` = %d", $entry_id), ARRAY_A);   //db call ok; no-cache ok 
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $entry_meta_data )   /* never interpolate raw */
+		$entry_meta_data = $wpdb->get_results($wpdb->prepare("SELECT * FROM `" . $wpdb->prefix . "wfb_form_entry_meta` WHERE `entry_id` = %d", $entry_id), ARRAY_A);   //db call ok; no-cache ok
```

### ⚫ XSS — `fields/dropdown/field.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/fields/dropdown/field.php
+++ b/fields/dropdown/field.php
@@ -50 +50 @@
+					// FIX: esc_html( $option[ 'value' ] )   /* or esc_attr / wp_kses_post depending on context */
 					<option value="<?php echo esc_attr( $option[ 'value' ] ); ?>" <?php if ( $field_value == $option[ 'value' ] ){ ?>selected="selected"<?php } ?> data-calc-value="<?php echo esc_attr( Qcformbuilder_Forms_Field_Util::get_option_calculation_value( $option, $field, $form ) ); ?>" <?php if ( isset( $disabled[$option_key] ) &&  $disabled[$option_key] === true ) { ?>disabled<?php } ?>>
```

### ⚫ XSS — `ui/edit.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ui/edit.php
+++ b/ui/edit.php
@@ -104 +104 @@
+// FIX: esc_html( $_GET[ 'edit' ] )   /* or esc_attr / wp_kses_post depending on context */
 echo "<input id=\"form_id_field\" name=\"config[ID]\" value=\"" . esc_attr( $_GET[ 'edit' ] ) . "\" type=\"hidden\">";
```

### ⚫ XSS — `ui/edit.php:105` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ui/edit.php
+++ b/ui/edit.php
@@ -105 +105 @@
+// FIX: esc_html( $element[ 'db_id' ] )   /* or esc_attr / wp_kses_post depending on context */
 echo "<input id=\"form_db_id_field\" name=\"config[db_id]\" value=\"" . esc_attr( $element[ 'db_id' ] ) . "\" type=\"hidden\">";
```

### ⚫ XSS — `ui/edit.php:702` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ui/edit.php
+++ b/ui/edit.php
@@ -702 +702 @@
+			// FIX: esc_html( $element['name'] )   /* or esc_attr / wp_kses_post depending on context */
 			<?php echo esc_attr( $element['name'] ); ?>
```

### ⚫ XSS — `ui/edit.php:724` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ui/edit.php
+++ b/ui/edit.php
@@ -724 +724 @@
+		// FIX: esc_html( $element[ 'ID' ] )   /* or esc_attr / wp_kses_post depending on context */
 		<!--<a class="button qcformbuilder-header-preview-button" target="_blank" href="<?php echo esc_url( Qcformbuilder_Forms_Admin::preview_link( $element[ 'ID' ] ) ); ?>">
```

### ⚫ XSS — `ui/edit.php:731` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ui/edit.php
+++ b/ui/edit.php
@@ -731 +731 @@
+			// FIX: esc_html( $element[ 'ID' ] )   /* or esc_attr / wp_kses_post depending on context */
 			href="<?php echo esc_url( Qcformbuilder_Forms_Admin::form_edit_link($element[ 'ID' ] )); ?>"
```

### ⚫ XSS — `ui/edit.php:743` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ui/edit.php
+++ b/ui/edit.php
@@ -743 +743 @@
+			// FIX: esc_html( $element[ 'ID' ] )   /* or esc_attr / wp_kses_post depending on context */
 			data-form="<?php echo esc_attr( $element[ 'ID' ] ); ?>"
```

### ⚫ XSS — `ui/edit.php:744` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ui/edit.php
+++ b/ui/edit.php
@@ -744 +744 @@
+			// FIX: esc_html( $element[ 'db_id' ] )   /* or esc_attr / wp_kses_post depending on context */
 			data-revision="<?php echo esc_attr( $element[ 'db_id' ] ); ?>"
```

### ⚫ XSS — `ui/edit.php:745` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ui/edit.php
+++ b/ui/edit.php
@@ -745 +745 @@
+		    // FIX: esc_html( $element[ 'ID' ] )   /* or esc_attr / wp_kses_post depending on context */
 		    data-edit-link="<?php echo esc_url( Qcformbuilder_Forms_Admin::form_edit_link($element[ 'ID' ] )); ?>"
```

### ⚫ XSS — `ui/edit.php:752` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ui/edit.php
+++ b/ui/edit.php
@@ -752 +752 @@
+		// FIX: esc_html( $element[ 'ID' ] )   /* or esc_attr / wp_kses_post depending on context */
 		<a class="button qcformbuilder-header-preview-button" target="_blank" href="<?php echo esc_url( Qcformbuilder_Forms_Admin::preview_link( $element[ 'ID' ], $element[ 'db_id' ] ) ); ?>">
```

### ⚫ XSS — `ui/entries.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ui/entries.php
+++ b/ui/entries.php
@@ -9 +9 @@
+			// FIX: esc_html( $form[ 'name' ] )   /* or esc_attr / wp_kses_post depending on context */
 			<span class="qcformbuilder-forms-name"><?php echo esc_html(  $form[ 'name' ] ); ?><span class="qcformbuilder-forms-name">
```

### ⚫ XSS — `ui/entries.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ui/entries.php
+++ b/ui/entries.php
@@ -13 +13 @@
+				// FIX: esc_html( $form['ID'] )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="button" href="admin.php?page=qcformbuilder-forms&edit=<?php echo esc_attr( $form['ID'] ); ?>">
```

---

```
======================================
Round Summary

Target:          conversational-forms
Version:         1.4.7
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      15  FalsePositives(x-verified): 21
Root Cause:      echo get_avatar( Qcformbuilder_Forms::do_magic_tags( $defaults['email'] ), (int)
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

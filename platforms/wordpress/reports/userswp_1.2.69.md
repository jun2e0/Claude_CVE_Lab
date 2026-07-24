# Vulnerability Scan Report — `userswp` v1.2.69

- Generated: 2026-07-24 07:20:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6449b9910d6ebbff3b1b402a1120b8e773094d4db6187673130452c4b6e67c88`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 5 |
| 🔵 inconclusive_authgated | 4 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 45 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/class-profile.php:1521` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-profile.php
+++ b/includes/class-profile.php
@@ -1521 +1521 @@
+// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 echo $return; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟢 XSS — `includes/class-profile.php:1534` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-profile.php
+++ b/includes/class-profile.php
@@ -1534 +1534 @@
+// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 echo $return; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟢 XSS — `includes/class-profile.php:1555` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-profile.php
+++ b/includes/class-profile.php
@@ -1555 +1555 @@
+// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 echo $return; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟢 XSS — `includes/class-profile.php:1568` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-profile.php
+++ b/includes/class-profile.php
@@ -1568 +1568 @@
+// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 echo $return; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟢 XSS — `includes/class-templates.php:759` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-templates.php
+++ b/includes/class-templates.php
@@ -759 +759 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🔵 XSS — `admin/settings/class-formbuilder.php:2570` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/settings/class-formbuilder.php
+++ b/admin/settings/class-formbuilder.php
@@ -2570 +2570 @@
+				// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 				echo $return; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🔵 XSS — `admin/settings/class-formbuilder.php:3237` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/settings/class-formbuilder.php
+++ b/admin/settings/class-formbuilder.php
@@ -3237 +3237 @@
+				// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 				echo $return; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🔵 XSS — `admin/settings/class-formbuilder.php:3294` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/settings/class-formbuilder.php
+++ b/admin/settings/class-formbuilder.php
@@ -3294 +3294 @@
+					// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 					echo $return; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🔵 LFI — `includes/class-import-export.php:161` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-import-export.php
+++ b/includes/class-import-export.php
@@ -161 +161 @@
+        // FIX: use an allowlist; validate_file($settings) and restrict to a known base dir
         $settings = (array) json_decode( file_get_contents( $import_file ), true );
```

### ⚪ SQLI — `admin/settings/class-uwp-settings-user-sorting.php:381` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/settings/class-uwp-settings-user-sorting.php
+++ b/admin/settings/class-uwp-settings-user-sorting.php
@@ -381 +381 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $tabs )   /* never interpolate raw */
 				$tabs = $wpdb->get_results( 'SELECT * FROM  ' . $table_name . ' order by sort_order asc' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
```

## Cross-verified false positives

### ⚫ SQLI — `admin/settings/class-uwp-settings-profile-tabs.php:478` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings/class-uwp-settings-profile-tabs.php
+++ b/admin/settings/class-uwp-settings-profile-tabs.php
@@ -478 +478 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $tabs )   /* never interpolate raw */
             $tabs = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM  ' . $table_name . ' where form_type = %s AND form_id = %s order by sort_order asc', array( $form_type, $form_id ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
```

### ⚫ XSS — `admin/settings/class-uwp-settings-profile-tabs.php:914` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings/class-uwp-settings-profile-tabs.php
+++ b/admin/settings/class-uwp-settings-profile-tabs.php
@@ -914 +914 @@
+					    // FIX: esc_html( $lastid )   /* or esc_attr / wp_kses_post depending on context */
 					    echo esc_html( $lastid );
```

### ⚫ XSS — `admin/settings/class-uwp-settings-user-sorting.php:696` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings/class-uwp-settings-user-sorting.php
+++ b/admin/settings/class-uwp-settings-user-sorting.php
@@ -696 +696 @@
+						// FIX: esc_html( $lastid )   /* or esc_attr / wp_kses_post depending on context */
 						echo esc_html( $lastid );
```

### ⚫ XSS — `includes/class-forms.php:4430` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-forms.php
+++ b/includes/class-forms.php
@@ -4430 +4430 @@
+				// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 				die( wp_kses_post( $result->get_error_message() ) );
```

### ⚫ SQLI — `includes/class-profile.php:1540` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-profile.php
+++ b/includes/class-profile.php
@@ -1540 +1540 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $fields )   /* never interpolate raw */
 		$fields     = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM " . $table_name . " WHERE form_type = %s AND field_type = 'file' AND is_active = '1' ORDER BY sort_order ASC", array( $type ) ) );
```

### ⚫ XSS — `includes/class-profile.php:1793` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-profile.php
+++ b/includes/class-profile.php
@@ -1793 +1793 @@
+                // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
                 var uwp_popup_type = '<?php echo esc_attr( $type ); ?>';
```

### ⚫ XSS — `includes/class-profile.php:1807` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-profile.php
+++ b/includes/class-profile.php
@@ -1807 +1807 @@
+                    // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
                     $('#uwp_upload_<?php echo esc_attr( $type ); ?>').on('change', function (e) {
```

### ⚫ XSS — `includes/class-profile.php:1825` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-profile.php
+++ b/includes/class-profile.php
@@ -1825 +1825 @@
+                        // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
                         fd.append('<?php echo esc_attr( $type ); ?>', file);
```

### ⚫ XSS — `includes/class-profile.php:1828` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-profile.php
+++ b/includes/class-profile.php
@@ -1828 +1828 @@
+                        // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
                         fd.append('uwp_popup_type', '<?php echo esc_attr( $type ); ?>');
```

### ⚫ XSS — `includes/class-templates.php:754` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-templates.php
+++ b/includes/class-templates.php
@@ -754 +754 @@
+                       // FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
                        value="<?php echo esc_html( $value ); ?>">
```

### ⚫ XSS — `includes/class-templates.php:860` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-templates.php
+++ b/includes/class-templates.php
@@ -860 +860 @@
+				// FIX: esc_html( $_GET['login'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="uwp_reset_username" value="' . esc_attr( $_GET['login'] ) . '" />';
```

### ⚫ XSS — `includes/class-templates.php:861` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-templates.php
+++ b/includes/class-templates.php
@@ -861 +861 @@
+				// FIX: esc_html( $_GET['key'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="uwp_reset_key" value="' . esc_attr( $_GET['key'] ) . '" />';
```

### ⚫ XSS — `includes/class-templates.php:1217` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-templates.php
+++ b/includes/class-templates.php
@@ -1217 +1217 @@
+											// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 											echo '<option value="' . esc_attr( $key ) . '"' . selected( $value, $key, false ) . '>' . esc_attr( $val . $default ) . '</option>';
```

### ⚫ XSS — `templates/bootstrap/modal-profile-image-crop.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/bootstrap/modal-profile-image-crop.php
+++ b/templates/bootstrap/modal-profile-image-crop.php
@@ -26 +26 @@
+		// FIX: esc_html( $image_url )   /* or esc_attr / wp_kses_post depending on context */
 		<img src="<?php echo esc_url( $image_url ); ?>" id="uwp-<?php echo esc_attr( $type ); ?>-to-crop" />
```

### ⚫ XSS — `templates/bootstrap/modal-profile-image-crop.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/bootstrap/modal-profile-image-crop.php
+++ b/templates/bootstrap/modal-profile-image-crop.php
@@ -31 +31 @@
+	// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 	<button type="button" data-type="<?php echo esc_attr( $type ); ?>" class="btn btn-outline-primary uwp_modal_btn uwp-modal-close" data-<?php echo ( $aui_bs5 ? 'bs-' : '' ); ?>dismiss="modal"><?php esc_html_e( 'Cancel', 'userswp' ); ?></button>
```

### ⚫ XSS — `templates/bootstrap/modal-profile-image-crop.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/bootstrap/modal-profile-image-crop.php
+++ b/templates/bootstrap/modal-profile-image-crop.php
@@ -32 +32 @@
+	// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 	<div class="uwp-<?php echo esc_attr( $type ); ?>-crop-p-wrap">
```

### ⚫ XSS — `templates/bootstrap/modal-profile-image-crop.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/bootstrap/modal-profile-image-crop.php
+++ b/templates/bootstrap/modal-profile-image-crop.php
@@ -33 +33 @@
+		// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 		<div id="<?php echo esc_attr( $type ); ?>-crop-actions">
```

### ⚫ XSS — `templates/bootstrap/modal-profile-image.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/bootstrap/modal-profile-image.php
+++ b/templates/bootstrap/modal-profile-image.php
@@ -26 +26 @@
+	// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 	<form id="uwp-upload-<?php echo esc_attr( $type ); ?>-form" method="post" enctype="multipart/form-data">
```

### ⚫ XSS — `templates/bootstrap/modal-profile-image.php:78` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/bootstrap/modal-profile-image.php
+++ b/templates/bootstrap/modal-profile-image.php
@@ -78 +78 @@
+	// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 	<div class="uwp-<?php echo esc_attr( $type ); ?>-crop-p-wrap">
```

### ⚫ XSS — `templates/bootstrap/modal-profile-image.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/bootstrap/modal-profile-image.php
+++ b/templates/bootstrap/modal-profile-image.php
@@ -79 +79 @@
+		// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 		<div id="<?php echo esc_attr( $type ); ?>-crop-actions">
```

### ⚫ XSS — `templates/modal-profile-image-crop.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/modal-profile-image-crop.php
+++ b/templates/modal-profile-image-crop.php
@@ -12 +12 @@
+// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 <div class="uwp-bs-modal uwp_fade uwp_show" id="uwp-<?php echo esc_attr( $type ); ?>-modal">
```

### ⚫ XSS — `templates/modal-profile-image-crop.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/modal-profile-image-crop.php
+++ b/templates/modal-profile-image-crop.php
@@ -25 +25 @@
+				// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 				<button type="button" class="close uwp-modal-close" data-type="<?php echo esc_attr( $type ); ?>" data-<?php echo ( $aui_bs5 ? 'bs-' : '' ); ?>dismiss="modal" aria-label="Close"><span aria-hidden="true">&times;</span></button>
```

### ⚫ XSS — `templates/modal-profile-image-crop.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/modal-profile-image-crop.php
+++ b/templates/modal-profile-image-crop.php
@@ -30 +30 @@
+					// FIX: esc_html( $image_url )   /* or esc_attr / wp_kses_post depending on context */
 					<img src="<?php echo esc_url( $image_url ); ?>" id="uwp-<?php echo esc_attr( $type ); ?>-to-crop" />
```

### ⚫ XSS — `templates/modal-profile-image-crop.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/modal-profile-image-crop.php
+++ b/templates/modal-profile-image-crop.php
@@ -34 +34 @@
+				// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 				<div class="uwp-<?php echo esc_attr( $type ); ?>-crop-p-wrap">
```

### ⚫ XSS — `templates/modal-profile-image-crop.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/modal-profile-image-crop.php
+++ b/templates/modal-profile-image-crop.php
@@ -35 +35 @@
+					// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 					<div id="<?php echo esc_attr( $type ); ?>-crop-actions">
```

### ⚫ XSS — `templates/modal-profile-image-crop.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/modal-profile-image-crop.php
+++ b/templates/modal-profile-image-crop.php
@@ -37 +37 @@
+							// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="hidden" name="uwpx" value="" id="<?php echo esc_attr( $type ); ?>-x" />
```

### ⚫ XSS — `templates/modal-profile-image-crop.php:38` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/modal-profile-image-crop.php
+++ b/templates/modal-profile-image-crop.php
@@ -38 +38 @@
+							// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="hidden" name="uwpy" value="" id="<?php echo esc_attr( $type ); ?>-y" />
```

### ⚫ XSS — `templates/modal-profile-image-crop.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/modal-profile-image-crop.php
+++ b/templates/modal-profile-image-crop.php
@@ -39 +39 @@
+							// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="hidden" name="uwpw" value="" id="<?php echo esc_attr( $type ); ?>-w" />
```

### ⚫ XSS — `templates/modal-profile-image-crop.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/modal-profile-image-crop.php
+++ b/templates/modal-profile-image-crop.php
@@ -40 +40 @@
+							// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="hidden" name="uwph" value="" id="<?php echo esc_attr( $type ); ?>-h" />
```

### ⚫ XSS — `templates/modal-profile-image-crop.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/modal-profile-image-crop.php
+++ b/templates/modal-profile-image-crop.php
@@ -41 +41 @@
+							// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="hidden" id="uwp-<?php echo esc_attr( $type ); ?>-crop-image" name="uwp_crop" value="<?php echo esc_attr( $image_url ); ?>" />
```

### ⚫ XSS — `templates/modal-profile-image-crop.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/modal-profile-image-crop.php
+++ b/templates/modal-profile-image-crop.php
@@ -42 +42 @@
+							// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="hidden" name="uwp_crop_nonce" value="<?php echo esc_attr( wp_create_nonce( 'uwp_crop_nonce_'.$type ) ); ?>" />
```

### ⚫ XSS — `templates/modal-profile-image-crop.php:43` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/modal-profile-image-crop.php
+++ b/templates/modal-profile-image-crop.php
@@ -43 +43 @@
+							// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="submit" name="uwp_<?php echo esc_attr( $type ); ?>_crop" value="<?php esc_attr_e('Apply', 'userswp'); ?>" class="button button-primary" id="save_uwp_<?php echo esc_attr( $type ); ?>" />
```

### ⚫ XSS — `templates/modal-profile-image-crop.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/modal-profile-image-crop.php
+++ b/templates/modal-profile-image-crop.php
@@ -47 +47 @@
+				// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 				<button type="button" data-type="<?php echo esc_attr( $type ); ?>" class="button uwp_modal_btn uwp-modal-close" data-<?php echo ( $aui_bs5 ? 'bs-' : '' ); ?>dismiss="modal"><?php esc_html_e( 'Cancel', 'userswp' ); ?></button>
```

### ⚫ XSS — `templates/modal-profile-image.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/modal-profile-image.php
+++ b/templates/modal-profile-image.php
@@ -25 +25 @@
+				// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 				<button type="button" class="close uwp-modal-close" data-type="<?php echo esc_attr( $type ); ?>" data-<?php echo ( $aui_bs5 ? 'bs-' : '' ); ?>dismiss="modal" aria-label="Close"><span aria-hidden="true">&times;</span></button>
```

### ⚫ XSS — `templates/modal-profile-image.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/modal-profile-image.php
+++ b/templates/modal-profile-image.php
@@ -29 +29 @@
+				// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 				<form id="uwp-upload-<?php echo esc_attr( $type ); ?>-form" method="post" enctype="multipart/form-data">
```

### ⚫ XSS — `templates/modal-profile-image.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/modal-profile-image.php
+++ b/templates/modal-profile-image.php
@@ -31 +31 @@
+					// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="uwp_<?php echo esc_attr( $type ); ?>_submit" value="" />
```

### ⚫ XSS — `templates/modal-profile-image.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/modal-profile-image.php
+++ b/templates/modal-profile-image.php
@@ -32 +32 @@
+					// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 					<button type="button" class="uwp_upload_button" onclick="document.getElementById('uwp_upload_<?php echo esc_js( $type ); ?>').click();"><?php echo esc_html__( 'Upload', 'userswp' ); ?> <?php echo esc_html( $type ); ?></button>
```

### ⚫ XSS — `templates/modal-profile-image.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/modal-profile-image.php
+++ b/templates/modal-profile-image.php
@@ -33 +33 @@
+					// FIX: esc_html( $files )   /* or esc_attr / wp_kses_post depending on context */
 					<p style="text-align: center"><?php echo esc_html__('Note: Max upload image size:', 'userswp') . ' ' . esc_html( $files->uwp_formatSizeUnits($files->uwp_get_max_upload_size($type)) ); ?></p>
```

### ⚫ XSS — `templates/modal-profile-image.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/modal-profile-image.php
+++ b/templates/modal-profile-image.php
@@ -35 +35 @@
+						// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 						<input name="uwp_<?php echo esc_attr( $type ); ?>_file" id="uwp_upload_<?php echo esc_attr( $type ); ?>" required="required" type="file" value="">
```

### ⚫ XSS — `templates/modal-profile-image.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/modal-profile-image.php
+++ b/templates/modal-profile-image.php
@@ -41 +41 @@
+				// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 				<div class="uwp-<?php echo esc_attr( $type ); ?>-crop-p-wrap">
```

### ⚫ XSS — `templates/modal-profile-image.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/modal-profile-image.php
+++ b/templates/modal-profile-image.php
@@ -42 +42 @@
+					// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 					<div id="<?php echo esc_attr( $type ); ?>-crop-actions">
```

### ⚫ XSS — `templates/modal-profile-image.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/modal-profile-image.php
+++ b/templates/modal-profile-image.php
@@ -44 +44 @@
+                            // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="hidden" name="uwp_reset_nonce" id="uwp_reset_nonce" value="<?php echo esc_attr( wp_create_nonce( 'uwp_reset_nonce_' . $type . '_' . $user_id ) ); ?>">
```

### ⚫ XSS — `templates/modal-profile-image.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/modal-profile-image.php
+++ b/templates/modal-profile-image.php
@@ -45 +45 @@
+							// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="submit" name="uwp_<?php echo esc_attr( $type ); ?>_reset" value="<?php esc_html_e('Reset to Default', 'userswp'); ?>" class="button button-primary" id="reset_uwp_<?php echo esc_attr( $type ); ?>" />
```

### ⚫ XSS — `templates/modal-profile-image.php:46` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/modal-profile-image.php
+++ b/templates/modal-profile-image.php
@@ -46 +46 @@
+							// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="submit" name="uwp_<?php echo esc_attr( $type ); ?>_crop" disabled="disabled" value="<?php esc_html_e('Apply', 'userswp'); ?>" class="button button-primary" id="save_uwp_<?php echo esc_attr( $type ); ?>" />
```

### ⚫ XSS — `templates/modal-profile-image.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/modal-profile-image.php
+++ b/templates/modal-profile-image.php
@@ -50 +50 @@
+				// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 				<button type="button" data-type="<?php echo esc_attr( $type ); ?>" class="button uwp_modal_btn uwp-modal-close" data-<?php echo ( $aui_bs5 ? 'bs-' : '' ); ?>dismiss="modal"><?php esc_html_e( 'Cancel', 'userswp' ); ?></button>
```

---

```
======================================
Round Summary

Target:          userswp
Version:         1.2.69
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      10  FalsePositives(x-verified): 45
Root Cause:      echo $return; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

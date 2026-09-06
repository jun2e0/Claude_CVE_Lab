# Vulnerability Scan Report — `ooohboi-steroids-for-elementor` v2.1.28

- Generated: 2026-09-06 22:36:06Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `15d80cd1bbfa4b0fc52ccafaa398b025fc74b41355f77553621af9ac0dc0e615`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| ⚫ likely_false_positive | 10 |

> Knowledge base has 11 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🔶 FILE_UPLOAD — `inc/exopite-simple-options/upload-class.php:161` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in file_uploader (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `inc/exopite-simple-options/upload-class.php:185` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/inc/exopite-simple-options/upload-class.php
+++ b/inc/exopite-simple-options/upload-class.php
@@ -185 +185 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$movefile         = wp_handle_upload( $uploaded_file, $upload_overrides );
```

### ⚫ DESERIALIZE — `inc/exopite-simple-options/exopite-simple-options-framework-class.php:1118` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/inc/exopite-simple-options/exopite-simple-options-framework-class.php
+++ b/inc/exopite-simple-options/exopite-simple-options-framework-class.php
@@ -1118 +1118 @@
+// FIX: json_decode($options_array_from_post_meta) OR unserialize($options_array_from_post_meta, ['allowed_classes' => false])
 $options_array_from_post_meta = maybe_unserialize( $post_meta[ $this->unique ][0] );
```

### ⚫ FILE_UPLOAD — `inc/exopite-simple-options/upload-class.php:241` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $filepath/$url)]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/inc/exopite-simple-options/upload-class.php
+++ b/inc/exopite-simple-options/upload-class.php
@@ -241 +241 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attach_id = wp_insert_attachment( $attachment, $updated_url, $post_id );
```

### ⚫ XSS — `controls/ooohboi-better-templates-library.php:216` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controls/ooohboi-better-templates-library.php
+++ b/controls/ooohboi-better-templates-library.php
@@ -216 +216 @@
+		// FIX: esc_html( $_POST[ 'nonce' ] )   /* or esc_attr / wp_kses_post depending on context */
 		if( ! wp_verify_nonce( $_POST[ 'nonce' ], 'ele-btl-ajax-nonce' ) ) die( esc_html__( 'You are not allowed to perform this action!', 'ooohboi-steroids' ) ); // bail if nonce-busted!
```

### ⚫ XSS — `controls/ooohboi-better-templates-library.php:243` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controls/ooohboi-better-templates-library.php
+++ b/controls/ooohboi-better-templates-library.php
@@ -243 +243 @@
+		// FIX: esc_html( $_POST[ 'nonce' ] )   /* or esc_attr / wp_kses_post depending on context */
 		if( ! wp_verify_nonce( $_POST[ 'nonce' ], 'ele-btl-ajax-nonce' ) ) die( esc_html__( 'You are not allowed to perform this action!', 'ooohboi-steroids' ) ); // bail if nonce-busted!
```

### ⚫ OPTIONS_WRITE — `inc/exopite-simple-options/exopite-simple-options-framework-class.php:622` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/exopite-simple-options/exopite-simple-options-framework-class.php
+++ b/inc/exopite-simple-options/exopite-simple-options-framework-class.php
@@ -622 +622 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				delete_option( sanitize_key( $_POST['unique'] ) );
```

### ⚫ BROKEN_ACCESS_CONTROL — `inc/exopite-simple-options/exopite-simple-options-framework-class.php:424` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:exopite-sof-import-options`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax import_options() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `inc/exopite-simple-options/exopite-simple-options-framework-class.php:425` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:exopite-sof-reset-options`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax reset_options() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `includes/notices/class-ob-wdkit-preview-popup.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unauth-ajax:ob_dont_show_again`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. unauth-ajax handler ob_dont_show_again() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['Ooohboi_Wdkit_Preview_Popup'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `includes/notices/class-ob-wdkit-preview-popup.php:86` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:ob_dont_show_again`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax ob_dont_show_again() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ooohboi-steroids-for-elementor
Version:         2.1.28
Finding:         file_upload via NO-EXT-CHECK
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 10
Root Cause:      no whitelist and no blacklist in this function
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

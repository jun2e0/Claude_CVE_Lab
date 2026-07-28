# Vulnerability Scan Report — `ooohboi-steroids-for-elementor` v2.1.28

- Generated: 2026-07-28 00:55:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `15d80cd1bbfa4b0fc52ccafaa398b025fc74b41355f77553621af9ac0dc0e615`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 4 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `inc/exopite-simple-options/upload-class.php:185` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/inc/exopite-simple-options/upload-class.php
+++ b/inc/exopite-simple-options/upload-class.php
@@ -185 +185 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$movefile         = wp_handle_upload( $uploaded_file, $upload_overrides );
```

### 🟢 DESERIALIZE — `inc/exopite-simple-options/exopite-simple-options-framework-class.php:1118` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/inc/exopite-simple-options/exopite-simple-options-framework-class.php
+++ b/inc/exopite-simple-options/exopite-simple-options-framework-class.php
@@ -1118 +1118 @@
+// FIX: json_decode($options_array_from_post_meta) OR unserialize($options_array_from_post_meta, ['allowed_classes' => false])
 $options_array_from_post_meta = maybe_unserialize( $post_meta[ $this->unique ][0] );
```

### 🟢 FILE_UPLOAD — `inc/exopite-simple-options/upload-class.php:241` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $filepath/$url)]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/inc/exopite-simple-options/upload-class.php
+++ b/inc/exopite-simple-options/upload-class.php
@@ -241 +241 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attach_id = wp_insert_attachment( $attachment, $updated_url, $post_id );
```

### ⚪ XSS — `inc/exopite-simple-options/exopite-simple-options-framework-class.php:1742` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/exopite-simple-options/exopite-simple-options-framework-class.php
+++ b/inc/exopite-simple-options/exopite-simple-options-framework-class.php
@@ -1742 +1742 @@
+					// FIX: esc_html( $value['title'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo $value['title'];
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/notices/class-ob-wdkit-preview-popup.php:87` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ob_dont_show_again`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ob_dont_show_again() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['Ooohboi_Wdkit_Preview_Popup'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/notices/class-ob-wdkit-preview-popup.php:86` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ob_dont_show_again`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ob_dont_show_again() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/exopite-simple-options/exopite-simple-options-framework-class.php:424` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:exopite-sof-import-options`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax import_options() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/exopite-simple-options/exopite-simple-options-framework-class.php:425` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:exopite-sof-reset-options`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax reset_options() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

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

---

```
======================================
Round Summary

Target:          ooohboi-steroids-for-elementor
Version:         2.1.28
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 2
Root Cause:      $movefile         = wp_handle_upload( $uploaded_file, $upload_overrides );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

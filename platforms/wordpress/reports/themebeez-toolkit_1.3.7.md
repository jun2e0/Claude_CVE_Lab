# Vulnerability Scan Report — `themebeez-toolkit` v1.3.7

- Generated: 2026-07-25 06:00:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9e3257af6a6ece4d148a89eb2c89cf7762eb25f9e2f4b48579cb8b3907c0ab47`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `includes/demo-importer/class-tt-helpers.php:507` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/demo-importer/class-tt-helpers.php
+++ b/includes/demo-importer/class-tt-helpers.php
@@ -507 +507 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$content_file_info    = isset( $_FILES['content_file'] ) ? wp_handle_upload( $_FILES['content_file'], $upload_overrides ) : array(); // phpcs:ignore
```

### 🟠 FILE_UPLOAD — `includes/demo-importer/class-tt-helpers.php:508` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/demo-importer/class-tt-helpers.php
+++ b/includes/demo-importer/class-tt-helpers.php
@@ -508 +508 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$widget_file_info     = isset( $_FILES['widget_file'] ) ? wp_handle_upload( $_FILES['widget_file'], $upload_overrides ) : array(); // phpcs:ignore
```

### 🟠 FILE_UPLOAD — `includes/demo-importer/class-tt-helpers.php:509` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/demo-importer/class-tt-helpers.php
+++ b/includes/demo-importer/class-tt-helpers.php
@@ -509 +509 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$customizer_file_info = isset( $_FILES['customizer_file'] ) ? wp_handle_upload( $_FILES['customizer_file'], $upload_overrides ) : array(); // phpcs:ignore
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/theme-info/class-themebeez-toolkit-theme-info.php:202` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tt_about_action_dismiss_recommended_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler dismiss_recommended_action_callback() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/theme-info/class-themebeez-toolkit-theme-info.php:201` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:tt_about_action_dismiss_recommended_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_recommended_action_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/simple-mega-menu/class-simple-mega-menu-fields.php:159` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/simple-mega-menu/class-simple-mega-menu-fields.php
+++ b/includes/simple-mega-menu/class-simple-mega-menu-fields.php
@@ -159 +159 @@
+									// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 									<span class="menu-icon-holder"><i class="fa <?php echo esc_attr( $value ); ?>"></i></span>
```

### ⚫ XSS — `includes/simple-mega-menu/class-simple-mega-menu-fields.php:166` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/simple-mega-menu/class-simple-mega-menu-fields.php
+++ b/includes/simple-mega-menu/class-simple-mega-menu-fields.php
@@ -166 +166 @@
+							// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="text" id="<?php echo esc_attr( $id ); ?>" class="menu-icon-input widefat <?php echo esc_attr( $id ); ?>" name="<?php echo esc_attr( $name ); ?>" value="<?php echo esc_attr( $value ); ?>">
```

### ⚫ XSS — `includes/simple-mega-menu/class-simple-mega-menu-fields.php:179` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/simple-mega-menu/class-simple-mega-menu-fields.php
+++ b/includes/simple-mega-menu/class-simple-mega-menu-fields.php
@@ -179 +179 @@
+							// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="checkbox" value="1" id="<?php echo esc_attr( $id ); ?>" name="<?php echo esc_attr( $name ); ?>" <?php checked( 1, absint( $value ) ); ?>>
```

### ⚫ XSS — `includes/simple-mega-menu/class-simple-mega-menu-walker-nav-menu-edit.php:161` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/simple-mega-menu/class-simple-mega-menu-walker-nav-menu-edit.php
+++ b/includes/simple-mega-menu/class-simple-mega-menu-walker-nav-menu-edit.php
@@ -161 +161 @@
+						// FIX: esc_html( $item_id )   /* or esc_attr / wp_kses_post depending on context */
 						<a class="item-edit" id="edit-<?php echo esc_attr( $item_id ); ?>" href="<?php echo esc_url( $menu_item_edit_url ); ?>" aria-label="<?php esc_attr_e( 'Edit menu item', 'themebeez-toolkit' ); ?>">
```

### ⚫ XSS — `includes/theme-info/class-themebeez-toolkit-theme-info.php:475` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/theme-info/class-themebeez-toolkit-theme-info.php
+++ b/includes/theme-info/class-themebeez-toolkit-theme-info.php
@@ -475 +475 @@
+						// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<a href="' . esc_url( admin_url( 'admin.php?page=' . $this->theme_textdomain ) ) . '&tab=' . esc_attr( $tab_key ) . '" class="tt-nav-tab ' . ( $active_tab === $tab_key ? 'active' : '' ) . '" role="tab" data-toggle="tab">';
```

---

```
======================================
Round Summary

Target:          themebeez-toolkit
Version:         1.3.7
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 5
Root Cause:      $content_file_info    = isset( $_FILES['content_file'] ) ? wp_handle_upload( $_F
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

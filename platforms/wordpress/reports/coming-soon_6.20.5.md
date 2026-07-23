# Vulnerability Scan Report — `coming-soon` v6.20.5

- Generated: 2026-07-23 00:33:27Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `543beda1f01505010de2345ad1fa30e663ab3261ccfc64b66a7f6c470b8cf6c0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 8 |
| ⚫ likely_false_positive | 10 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `admin/includes/import-export-functions.php:701` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/admin/includes/import-export-functions.php
+++ b/admin/includes/import-export-functions.php
@@ -701 +701 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		if ( move_uploaded_file( $source, $targetzip ) ) {
```

### 🟠 FILE_UPLOAD — `admin/includes/import-export-functions.php:1187` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/admin/includes/import-export-functions.php
+++ b/admin/includes/import-export-functions.php
@@ -1187 +1187 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		if ( move_uploaded_file( $source, $targetzip ) ) {
```

### 🟢 SSRF — `admin/includes/template-functions.php:136` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $free_subscribed/$is_lite_view)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/admin/includes/template-functions.php
+++ b/admin/includes/template-functions.php
@@ -136 +136 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url, $args );
```

### 🟢 LFI — `app/functions-openai.php:337` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $image_url)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/functions-openai.php
+++ b/app/functions-openai.php
@@ -337 +337 @@
+// FIX: use an allowlist; validate_file($local_path) and restrict to a known base dir
 return file_get_contents( $local_path ); // phpcs:ignore
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-seedprod-admin.php:168` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:seedprod_lite_v2_create_page_from_template`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax seedprod_lite_v2_create_page_from_template() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-seedprod-admin.php:169` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:seedprod_lite_v2_subscribe_free_templates`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax seedprod_lite_v2_subscribe_free_templates() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-seedprod-admin.php:196` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:seedprod_lite_v2_import_theme_files`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax seedprod_lite_v2_import_theme_files() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-seedprod-admin.php:202` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:seedprod_lite_v2_import_landing_pages`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax seedprod_lite_v2_import_landing_pages() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/routes.php:102` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:seedprod_lite_run_one_click_upgrade`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler seedprod_lite_run_one_click_upgrade() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/routes.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:seedprod_lite_dismiss_settings_lite_cta`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax seedprod_lite_dismiss_settings_lite_cta() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/routes.php:68` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:seedprod_lite_template_subscribe`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax seedprod_lite_template_subscribe() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/routes.php:118` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:seedprod_lite_dismiss_upsell`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax seedprod_lite_dismiss_upsell() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `app/functions-openai.php:421` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/functions-openai.php
+++ b/app/functions-openai.php
@@ -421 +421 @@
+		// FIX: use an allowlist; validate_file($post_data) and restrict to a known base dir
 		$post_data = file_get_contents( 'php://input' );
```

### ⚫ XSS — `admin/partials/seedprod-admin-website-builder.php:242` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/seedprod-admin-website-builder.php
+++ b/admin/partials/seedprod-admin-website-builder.php
@@ -242 +242 @@
+							// FIX: esc_html( $_GET['s'] )   /* or esc_attr / wp_kses_post depending on context */
 							value="<?php echo isset( $_GET['s'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['s'] ) ) ) : ''; ?>" />
```

### ⚫ XSS — `app/render-dynamic-tags.php:232` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/render-dynamic-tags.php
+++ b/app/render-dynamic-tags.php
@@ -232 +232 @@
+	// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 	echo htmlentities( wp_kses_post( $value ) );  // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚫ XSS — `app/render-dynamic-tags.php:254` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/render-dynamic-tags.php
+++ b/app/render-dynamic-tags.php
@@ -254 +254 @@
+	// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 	echo wp_kses_post( $value );
```

### ⚫ XSS — `app/render-dynamic-tags.php:337` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/render-dynamic-tags.php
+++ b/app/render-dynamic-tags.php
@@ -337 +337 @@
+	// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 	echo wp_kses_post( $value );
```

### ⚫ XSS — `app/render-dynamic-tags.php:400` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/render-dynamic-tags.php
+++ b/app/render-dynamic-tags.php
@@ -400 +400 @@
+	// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 	echo wp_kses_post( $value );
```

### ⚫ XSS — `app/render-dynamic-tags.php:421` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/render-dynamic-tags.php
+++ b/app/render-dynamic-tags.php
@@ -421 +421 @@
+	// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 	echo wp_kses_post( $value );
```

### ⚫ XSS — `app/render-dynamic-tags.php:437` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/render-dynamic-tags.php
+++ b/app/render-dynamic-tags.php
@@ -437 +437 @@
+	// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 	echo wp_kses_post( $value );
```

### ⚫ XSS — `app/render-dynamic-tags.php:658` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/render-dynamic-tags.php
+++ b/app/render-dynamic-tags.php
@@ -658 +658 @@
+	// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 	echo wp_kses_post( $value );
```

### ⚫ XSS — `resources/views/builder.php:516` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/resources/views/builder.php
+++ b/resources/views/builder.php
@@ -516 +516 @@
+// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 var seedprod_page = <?php echo wp_json_encode( isset( $_GET['page'] ) ? sanitize_text_field( wp_unslash( $_GET['page'] ) ) : '' ); ?>;
```

---

```
======================================
Round Summary

Target:          coming-soon
Version:         6.20.5
Finding:         file_upload via move_uploaded_file
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 10
Root Cause:      if ( move_uploaded_file( $source, $targetzip ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

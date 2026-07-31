# Vulnerability Scan Report — `forminator` v1.56.2

- Generated: 2026-07-31 11:47:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `60807f24444d24c458e8e12561bc6dc9b65d2f6d282f93eda83746a2c655defa`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 16 |
| ⚪ needs_review | 5 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 24 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `library/abstracts/abstract-class-front-action.php:918` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/library/abstracts/abstract-class-front-action.php
+++ b/library/abstracts/abstract-class-front-action.php
@@ -918 +918 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				if ( false !== move_uploaded_file( $_FILES[ $field_name ]['tmp_name'], $file_path ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput
```

### 🟠 FILE_UPLOAD — `library/fields/upload.php:537` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/library/fields/upload.php
+++ b/library/fields/upload.php
@@ -537 +537 @@
+								// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 								move_uploaded_file( $file_object['tmp_name'], $file_path );
```

### 🟠 FILE_UPLOAD — `library/fields/upload.php:552` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/library/fields/upload.php
+++ b/library/fields/upload.php
@@ -552 +552 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				if ( false !== move_uploaded_file( $file_object['tmp_name'], $file_path ) ) {
```

### 🟡 XSS — `library/render/class-render-form.php:1517` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/library/render/class-render-form.php
+++ b/library/render/class-render-form.php
@@ -1517 +1517 @@
+// FIX: esc_html( $forminator_loader_script )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $forminator_loader_script; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
```

### 🟢 PLUGIN_INSTALL — `library/lib/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php:106` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches activate_plugin

**Suggested fix (diff):**

```diff
--- a/library/lib/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
+++ b/library/lib/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
@@ -106 +106 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 $activate = $this->activate_plugin( $plugin_path );
```

### 🔵 RCE — `admin/pages/integrations-page.php:230` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches call_user_func, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/pages/integrations-page.php
+++ b/admin/pages/integrations-page.php
@@ -230 +230 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $output ) + allowlist
 		$output = call_user_func( $callback, $query_args );
```

### ⚪ LFI — `addons/pro/googlesheet/lib/external/vendor-prefixed/google/auth/src/CredentialsLoader.php:78` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/addons/pro/googlesheet/lib/external/vendor-prefixed/google/auth/src/CredentialsLoader.php
+++ b/addons/pro/googlesheet/lib/external/vendor-prefixed/google/auth/src/CredentialsLoader.php
@@ -78 +78 @@
+        // FIX: use an allowlist; validate_file($jsonKey) and restrict to a known base dir
         $jsonKey = \file_get_contents($path);
```

### ⚪ LFI — `addons/pro/googlesheet/lib/external/vendor-prefixed/google/auth/src/CredentialsLoader.php:105` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/addons/pro/googlesheet/lib/external/vendor-prefixed/google/auth/src/CredentialsLoader.php
+++ b/addons/pro/googlesheet/lib/external/vendor-prefixed/google/auth/src/CredentialsLoader.php
@@ -105 +105 @@
+        // FIX: use an allowlist; validate_file($jsonKey) and restrict to a known base dir
         $jsonKey = \file_get_contents($path);
```

### ⚪ LFI — `addons/pro/googlesheet/lib/external/vendor-prefixed/google/auth/src/CredentialsLoader.php:219` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/addons/pro/googlesheet/lib/external/vendor-prefixed/google/auth/src/CredentialsLoader.php
+++ b/addons/pro/googlesheet/lib/external/vendor-prefixed/google/auth/src/CredentialsLoader.php
@@ -219 +219 @@
+        // FIX: use an allowlist; validate_file($jsonKey) and restrict to a known base dir
         $jsonKey = \file_get_contents($path);
```

### ⚪ PLUGIN_INSTALL — `library/lib/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php:127` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/library/lib/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
+++ b/library/lib/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
@@ -127 +127 @@
+	// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 	public function activate_plugin( string $plugin_slug ) {
```

### ⚪ PLUGIN_INSTALL — `library/lib/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php:133` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/library/lib/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
+++ b/library/lib/plugins-cross-sell-page/app/rest-endpoints/class-activate-plugin.php
@@ -133 +133 @@
+		// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 		$activate = activate_plugin( $plugin_slug );
```

### 🟣 BROKEN_ACCESS_CONTROL — `library/modules/custom-forms/front/front-action.php:145` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:forminator_multiple_file_upload`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler multiple_file_upload() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['forminator_submit_form'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `library/modules/custom-forms/front/front-action.php:148` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:forminator_check_stripe_checkout_session_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler check_stripe_checkout_session_status() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/class-admin-ajax.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:forminator_dismiss_welcome`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler dismiss_welcome() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/class-admin-ajax.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:forminator_dismiss_welcome`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_welcome() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/class-admin-ajax.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:forminator_save_captcha_popup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_captcha() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/class-admin-ajax.php:50` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:forminator_save_currency_popup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_currency() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/class-admin-ajax.php:56` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:forminator_save_pagination_listings_popup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_pagination_listings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/class-admin-ajax.php:61` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:forminator_save_uninstall_settings_popup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_uninstall_form() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/class-admin-ajax.php:77` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:forminator_save_privacy_settings_popup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_privacy_settings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/class-admin-ajax.php:115` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:forminator_save_dashboard_settings_popup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_dashboard_settings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/class-admin-ajax.php:126` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:forminator_dismiss_notification`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/class-admin-ajax.php:127` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:forminator_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_admin_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/class-admin-ajax.php:128` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:forminator_usage_tracking`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax toggle_usage_tracking() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/class-admin-ajax.php:132` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:forminator_later_notification`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax later_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/class-admin-ajax.php:139` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:forminator_delete_appearance_preset`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax delete_appearance_preset() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/class-admin-ajax.php:164` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:forminator_save_permissions`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax save_permissions() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `library/lib/hub-connector/inc/class-remote.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/library/lib/hub-connector/inc/class-remote.php
+++ b/library/lib/hub-connector/inc/class-remote.php
@@ -83 +83 @@
+		// FIX: use an allowlist; validate_file($raw_json) and restrict to a known base dir
 		$raw_json = file_get_contents( 'php://input' );
```

### ⚫ LFI — `library/modules/custom-forms/front/front-action.php:197` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/library/modules/custom-forms/front/front-action.php
+++ b/library/modules/custom-forms/front/front-action.php
@@ -197 +197 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body = trim( file_get_contents( 'php://input' ) );
```

### ⚫ XSS — `admin/views/common/list/summary.php:89` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/common/list/summary.php
+++ b/admin/views/common/list/summary.php
@@ -89 +89 @@
+					// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="page" value="<?php echo isset( $_GET['page'] ) ? esc_html( Forminator_Core::sanitize_text_field( 'page' ) ) : ''; /* phpcs:ignore WordPress.Security.NonceVerification.Recommended */ ?>" />
```

---

```
======================================
Round Summary

Target:          forminator
Version:         1.56.2
Finding:         file_upload via move_uploaded_file
Status:          likely_true_positive
Candidates:      27  FalsePositives(x-verified): 3
Root Cause:      if ( false !== move_uploaded_file( $_FILES[ $field_name ]['tmp_name'], $file_pat
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

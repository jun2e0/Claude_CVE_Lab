# Vulnerability Scan Report — `forminator` v1.55.1

- Generated: 2026-07-23 00:38:20Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `4104e2a611a427a2a2c4fa9fab4ad6af71742b27adb1a22d857f40401cf1a0c2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 14 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 3 |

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

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/class-admin-ajax.php:127` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:forminator_dismiss_notification`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/class-admin-ajax.php:128` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:forminator_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_admin_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/class-admin-ajax.php:129` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:forminator_usage_tracking`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax toggle_usage_tracking() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/class-admin-ajax.php:133` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:forminator_later_notification`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax later_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/class-admin-ajax.php:140` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:forminator_delete_appearance_preset`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax delete_appearance_preset() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/classes/class-admin-ajax.php:165` (medium confidence)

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

### ⚫ LFI — `library/modules/custom-forms/front/front-action.php:164` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/library/modules/custom-forms/front/front-action.php
+++ b/library/modules/custom-forms/front/front-action.php
@@ -164 +164 @@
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
Version:         1.55.1
Finding:         file_upload via move_uploaded_file
Status:          likely_true_positive
Candidates:      21  FalsePositives(x-verified): 3
Root Cause:      if ( false !== move_uploaded_file( $_FILES[ $field_name ]['tmp_name'], $file_pat
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

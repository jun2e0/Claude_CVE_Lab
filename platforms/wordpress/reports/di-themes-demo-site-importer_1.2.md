# Vulnerability Scan Report — `di-themes-demo-site-importer` v1.2

- Generated: 2026-08-18 02:26:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `43482c756e6c82fc86f02a2aea7b2b4c8dba8443f8037a16ae4c475d4e495de9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 6 |
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🟠 PRIVILEGE_ESCALATION — `inc/di-multipurpose/importers/class-wordpress-importer.php:395` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_insert_user_role`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_insert_user_role with no sanitizer/guard on the path. Dataflow: PRIVILEGE_ESCALATION candidate via dataflow [multi-hop]: taint reaches wp_insert_user_role

**Suggested fix (diff):**

```diff
--- a/inc/di-multipurpose/importers/class-wordpress-importer.php
+++ b/inc/di-multipurpose/importers/class-wordpress-importer.php
@@ -395 +395 @@
+						// FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
 						$user_id = wp_insert_user( $user_data );
```

### 🟠 XSS — `inc/di-multipurpose/importers/class-wordpress-importer.php:405` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/di-multipurpose/importers/class-wordpress-importer.php
+++ b/inc/di-multipurpose/importers/class-wordpress-importer.php
@@ -405 +405 @@
+							// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 							echo ' ' . $user_id->get_error_message();
```

### 🟠 FILE_UPLOAD — `inc/ocdi/inc/Helpers.php:443` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/inc/ocdi/inc/Helpers.php
+++ b/inc/ocdi/inc/Helpers.php
@@ -443 +443 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			wp_handle_upload( $_FILES['content_file'], $upload_overrides ) :
```

### 🟠 FILE_UPLOAD — `inc/ocdi/inc/Helpers.php:447` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/inc/ocdi/inc/Helpers.php
+++ b/inc/ocdi/inc/Helpers.php
@@ -447 +447 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			wp_handle_upload( $_FILES['widget_file'], $upload_overrides ) :
```

### 🟠 FILE_UPLOAD — `inc/ocdi/inc/Helpers.php:451` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/inc/ocdi/inc/Helpers.php
+++ b/inc/ocdi/inc/Helpers.php
@@ -451 +451 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			wp_handle_upload( $_FILES['customizer_file'], $upload_overrides ) :
```

### 🟠 FILE_UPLOAD — `inc/ocdi/inc/Helpers.php:455` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/inc/ocdi/inc/Helpers.php
+++ b/inc/ocdi/inc/Helpers.php
@@ -455 +455 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			wp_handle_upload( $_FILES['redux_file'], $upload_overrides ) :
```

### 🔶 FILE_UPLOAD — `inc/ocdi/inc/Helpers.php:421` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `TEST_TYPE=false`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: TEST_TYPE=false in process_uploaded_files (reach=AJAX-AUTH) - core mime check disabled

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `inc/ocdi/inc/Helpers.php:421` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in process_uploaded_files (reach=AJAX-AUTH) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          di-themes-demo-site-importer
Version:         1.2
Finding:         privilege_escalation via wp_insert_user_role
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      $user_id = wp_insert_user( $user_data );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

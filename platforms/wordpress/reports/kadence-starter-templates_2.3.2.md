# Vulnerability Scan Report — `kadence-starter-templates` v2.3.2

- Generated: 2026-07-29 08:19:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `62f0b3817340b80c136bf0fc524ee362242213f1390a24df6c4cf28a9938f4f7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 5 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `inc/class-helpers.php:503` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/inc/class-helpers.php
+++ b/inc/class-helpers.php
@@ -503 +503 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			wp_handle_upload( $_FILES['content_file'], $upload_overrides ) :
```

### 🟠 FILE_UPLOAD — `inc/class-helpers.php:507` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/inc/class-helpers.php
+++ b/inc/class-helpers.php
@@ -507 +507 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			wp_handle_upload( $_FILES['widget_file'], $upload_overrides ) :
```

### 🟠 FILE_UPLOAD — `inc/class-helpers.php:511` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/inc/class-helpers.php
+++ b/inc/class-helpers.php
@@ -511 +511 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			wp_handle_upload( $_FILES['customizer_file'], $upload_overrides ) :
```

### 🟠 FILE_UPLOAD — `inc/class-helpers.php:515` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/inc/class-helpers.php
+++ b/inc/class-helpers.php
@@ -515 +515 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			wp_handle_upload( $_FILES['redux_file'], $upload_overrides ) :
```

### 🔵 FILE_UPLOAD — `inc/class-import-export-option.php:273` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/class-import-export-option.php
+++ b/inc/class-import-export-option.php
@@ -273 +273 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$file                 = wp_handle_upload( $_FILES['kadence-starter-import-file'], $overrides );
```

### 🔵 PATH_TRAVERSAL — `inc/class-import-export-option.php:297` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches unlink, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/class-import-export-option.php
+++ b/inc/class-import-export-option.php
@@ -297 +297 @@
+		// FIX: sanitize_file_name( basename( $file['file'] ) ) + base-dir containment check
 		unlink( $file['file'] );
```

### ⚪ FILE_UPLOAD — `inc/class-import-export-option.php:406` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `download_url`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-import-export-option.php
+++ b/inc/class-import-export-option.php
@@ -406 +406 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$file_array['tmp_name'] = download_url( $file );
```

### 🟣 BROKEN_ACCESS_CONTROL — `class-kadence-starter-templates.php:176` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:kadence_import_demo_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax import_demo_data_ajax_callback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `class-kadence-starter-templates.php:179` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:kadence_import_customizer_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax import_customizer_data_ajax_callback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `class-kadence-starter-templates.php:181` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:kadence_import_single_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax import_demo_single_data_ajax_callback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `class-kadence-starter-templates.php:183` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:kadence_import_subscribe`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax subscribe_ajax_callback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `class-kadence-starter-templates.php:185` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:kadence_starter_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_starter_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `class-kadence-starter-templates.php:1918` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class-kadence-starter-templates.php
+++ b/class-kadence-starter-templates.php
@@ -1918 +1918 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $api_url );
```

---

```
======================================
Round Summary

Target:          kadence-starter-templates
Version:         2.3.2
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 1
Root Cause:      wp_handle_upload( $_FILES['content_file'], $upload_overrides ) :
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

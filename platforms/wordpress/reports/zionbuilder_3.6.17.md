# Vulnerability Scan Report — `zionbuilder` v3.6.17

- Generated: 2026-08-23 06:05:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a681c403ed13f0541b08803c6230bdf7ade8c9fc1199cd68f0b20fe32900bbc7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟠 CONTENT_DELETE — `includes/Api/RestControllers/Library.php:480` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_delete_post with no sanitizer/guard on the path. Dataflow: CONTENT_DELETE candidate via dataflow [multi-hop]: taint reaches wp_delete_post

**Suggested fix (diff):**

```diff
--- a/includes/Api/RestControllers/Library.php
+++ b/includes/Api/RestControllers/Library.php
@@ -480 +480 @@
+		// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 		$result      = wp_delete_post( $template_id, true );
```

### 🟠 CONTENT_DELETE — `includes/Api/RestControllers/Templates.php:538` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_delete_post with no sanitizer/guard on the path. Dataflow: CONTENT_DELETE candidate via dataflow [multi-hop]: taint reaches wp_delete_post

**Suggested fix (diff):**

```diff
--- a/includes/Api/RestControllers/Templates.php
+++ b/includes/Api/RestControllers/Templates.php
@@ -538 +538 @@
+				// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 				$result = wp_delete_post($template_id, true);
```

### 🟠 CONTENT_DELETE — `includes/Api/RestControllers/Templates.php:540` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_delete_post with no sanitizer/guard on the path. Dataflow: CONTENT_DELETE candidate via dataflow [multi-hop]: taint reaches wp_delete_post

**Suggested fix (diff):**

```diff
--- a/includes/Api/RestControllers/Templates.php
+++ b/includes/Api/RestControllers/Templates.php
@@ -540 +540 @@
+				// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 				$result = wp_trash_post($template_id);
```

### 🟠 FILE_UPLOAD — `includes/Api/RestControllers/Templates.php:770` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `download_url`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches download_url with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches download_url

**Suggested fix (diff):**

```diff
--- a/includes/Api/RestControllers/Templates.php
+++ b/includes/Api/RestControllers/Templates.php
@@ -770 +770 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$template_file_download = download_url($template_file_url);
```

### 🟢 OPTIONS_WRITE — `includes/CSSClasses.php:48` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $classes)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/CSSClasses.php
+++ b/includes/CSSClasses.php
@@ -48 +48 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option( self::CLASSES_OPTION_KEY, wp_json_encode( $classes ) );
```

### 🔶 SSRF — `includes/Screenshot.php:36` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** axis ssrf: UNSLASHED-REQUEST reaches an unvalidated wp_remote_* (no validation) from UNSLASHED-REQUEST in print_proxy_asset, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          zionbuilder
Version:         3.6.17
Finding:         content_delete via wp_delete_post
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      $result      = wp_delete_post( $template_id, true );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

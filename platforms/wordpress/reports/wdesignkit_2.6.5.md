# Vulnerability Scan Report — `wdesignkit` v2.6.5

- Generated: 2026-09-01 22:55:04Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2b659c6dde500d3242195c253781c1c718f58373e73b93ca8b02f627add9111d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🔶 axis_review | 9 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 4 |

> Knowledge base has 22 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `includes/admin/hooks/class-wdkit-widget-ajax.php:647` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/admin/hooks/class-wdkit-widget-ajax.php
+++ b/includes/admin/hooks/class-wdkit-widget-ajax.php
@@ -647 +647 @@
+					// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 					$uploaded_file = wp_handle_upload( $image, array( 'test_form' => false ) );
```

### 🟡 SSRF — `includes/admin/class-api.php:658` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-api.php
+++ b/includes/admin/class-api.php
@@ -658 +658 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SSRF — `includes/admin/notices/class-wdkit-deactivate-feedback.php:406` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/notices/class-wdkit-deactivate-feedback.php
+++ b/includes/admin/notices/class-wdkit-deactivate-feedback.php
@@ -406 +406 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟢 PATH_TRAVERSAL — `includes/admin/hooks/class-wdkit-widget-ajax.php:649` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches rename

**Suggested fix (diff):**

```diff
--- a/includes/admin/hooks/class-wdkit-widget-ajax.php
+++ b/includes/admin/hooks/class-wdkit-widget-ajax.php
@@ -649 +649 @@
+// FIX: sanitize_file_name( basename( $uploaded_file['file'] ) ) + base-dir containment check
 rename( $uploaded_file['file'], $widget_folder_u_r_l . '.' . $img_ext );
```

### 🟢 PATH_TRAVERSAL — `includes/admin/hooks/class-wdkit-widget-ajax.php:673` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches rename

**Suggested fix (diff):**

```diff
--- a/includes/admin/hooks/class-wdkit-widget-ajax.php
+++ b/includes/admin/hooks/class-wdkit-widget-ajax.php
@@ -673 +673 @@
+// FIX: sanitize_file_name( basename( $get_img ) ) + base-dir containment check
 rename( $get_img, $put_img );
```

### ⚪ SSRF — `includes/admin/class-api.php:546` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-api.php
+++ b/includes/admin/class-api.php
@@ -546 +546 @@
+			// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 			$response = wp_remote_post( $u_r_l . $name, $args );
```

### ⚪ RCE — `includes/admin/class-api.php:3510` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-api.php
+++ b/includes/admin/class-api.php
@@ -3510 +3510 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $callback ) + allowlist
 				return call_user_func( $callback, $data, $args );
```

### ⚪ PLUGIN_INSTALL — `includes/admin/class-api.php:6189` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `install_plugin`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-api.php
+++ b/includes/admin/class-api.php
@@ -6189 +6189 @@
+			// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 			$upgrader_plugin = new \Plugin_Upgrader( new \Plugin_Upgrader_Skin( $args ) );
```

### 🔶 FILE_UPLOAD — `includes/abilities/widgets/wdesignkit-create-widget.php:264` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `BLACKLIST-UPLOAD`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: BLACKLIST-UPLOAD in wdesignkit_mcp_create_widget (reach=?) - denies ['php'] | misses: phar,phtml,pht,phtm,htaccess,user.ini,shtml,inc,php5,php7

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/abilities/widgets/wdesignkit-duplicate-widget.php:70` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `BLACKLIST-UPLOAD`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: BLACKLIST-UPLOAD in wdesignkit_mcp_duplicate_widget (reach=?) - denies ['php'] | misses: phar,phtml,pht,phtm,htaccess,user.ini,shtml,inc,php5,php7

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/abilities/widgets/wdesignkit-get-widget.php:67` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `BLACKLIST-UPLOAD`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: BLACKLIST-UPLOAD in wdesignkit_mcp_get_widget (reach=?) - denies ['php'] | misses: phar,phtml,pht,phtm,htaccess,user.ini,shtml,inc,php5,php7

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/abilities/widgets/wdesignkit-import-widget.php:79` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `BLACKLIST-UPLOAD`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: BLACKLIST-UPLOAD in wdesignkit_mcp_import_widget (reach=?) - denies ? | misses: phar,phtml,pht,phtm,htaccess,user.ini,shtml,inc,php,php5

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/abilities/widgets/wdesignkit-delete-widget.php:78` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in wdesignkit_mcp_delete_widget (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/abilities/widgets/wdesignkit-download-widget.php:87` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in wdesignkit_mcp_download_widget (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/abilities/widgets/wdesignkit-pull-widget.php:87` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in wdesignkit_mcp_pull_widget (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/abilities/widgets/wdesignkit-sync-widget-code.php:85` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in wdesignkit_mcp_sync_widget_code (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/admin/class-api.php:1226` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in wdkit_save_wp_images (reach=AJAX-AUTH) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `includes/admin/class-api.php:4355` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-api.php
+++ b/includes/admin/class-api.php
@@ -4355 +4355 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $image_id = media_handle_sideload( $file_array, $inserted_post );
```

### ⚫ FILE_UPLOAD — `includes/admin/class-api.php:4491` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-api.php
+++ b/includes/admin/class-api.php
@@ -4491 +4491 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $image_id = media_handle_sideload( $file_array, $inserted_id );
```

### ⚫ SSRF — `includes/admin/notices/class-wdkit-review-form.php:169` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/notices/class-wdkit-review-form.php
+++ b/includes/admin/notices/class-wdkit-review-form.php
@@ -169 +169 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post('https://api.wdesignkit.com/api/wp/userreview', [
```

### ⚫ SSRF — `includes/admin/class-api.php:2789` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-api.php
+++ b/includes/admin/class-api.php
@@ -2789 +2789 @@
+			// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 			$response = wp_remote_post( $theme_api_url, $args );
```

---

```
======================================
Round Summary

Target:          wdesignkit
Version:         2.6.5
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      17  FalsePositives(x-verified): 4
Root Cause:      $uploaded_file = wp_handle_upload( $image, array( 'test_form' => false ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

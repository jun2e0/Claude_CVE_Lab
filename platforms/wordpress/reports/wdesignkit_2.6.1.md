# Vulnerability Scan Report — `wdesignkit` v2.6.1

- Generated: 2026-07-25 09:56:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0aa8be704757b9086316f143129965dc2496c786e62419d466ba956ad6e2dc84`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 12 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `includes/admin/hooks/class-wdkit-widget-ajax.php:549` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/admin/hooks/class-wdkit-widget-ajax.php
+++ b/includes/admin/hooks/class-wdkit-widget-ajax.php
@@ -549 +549 @@
+					// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 					$uploaded_file = wp_handle_upload( $image, array( 'test_form' => false ) );
```

### 🟠 SSRF — `includes/admin/hooks/class-wdkit-widget-ajax.php:580` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/admin/hooks/class-wdkit-widget-ajax.php
+++ b/includes/admin/hooks/class-wdkit-widget-ajax.php
@@ -580 +580 @@
+// FIX: wp_http_validate_url( $img_body ) + host allowlist before the request
 $img_body  = wp_remote_get( $d_img_url );
```

### 🟡 SSRF — `includes/admin/class-api.php:577` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-api.php
+++ b/includes/admin/class-api.php
@@ -577 +577 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 DESERIALIZE — `includes/admin/class-api.php:767` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-api.php
+++ b/includes/admin/class-api.php
@@ -767 +767 @@
+// FIX: json_decode($wdkit_licence) OR unserialize($wdkit_licence, ['allowed_classes' => false])
 $wdkit_licence = unserialize( $wdkit_licence );
```

### 🟡 DESERIALIZE — `includes/admin/class-api.php:2645` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-api.php
+++ b/includes/admin/class-api.php
@@ -2645 +2645 @@
+// FIX: json_decode($meta_val[0]) OR unserialize($meta_val[0], ['allowed_classes' => false])
 $meta_val[0] = maybe_unserialize( $meta_val[0] );
```

### 🟡 SSRF — `includes/admin/class-api.php:4477` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-api.php
+++ b/includes/admin/class-api.php
@@ -4477 +4477 @@
+// FIX: wp_http_validate_url( $img_body ) + host allowlist before the request
 $img_body = wp_remote_get( $img_url );
```

### 🟡 SSRF — `includes/admin/class-api.php:4556` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-api.php
+++ b/includes/admin/class-api.php
@@ -4556 +4556 @@
+// FIX: wp_http_validate_url( $img_body ) + host allowlist before the request
 $img_body = wp_remote_get( $img_url );
```

### 🟡 DESERIALIZE — `includes/admin/class-api.php:4783` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-api.php
+++ b/includes/admin/class-api.php
@@ -4783 +4783 @@
+// FIX: json_decode($response['data']) OR unserialize($response['data'], ['allowed_classes' => false])
 $response['data']['tpae_licence'] = unserialize( $response['data']['tpae_licence'] );
```

### 🟡 DESERIALIZE — `includes/admin/class-api.php:4787` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-api.php
+++ b/includes/admin/class-api.php
@@ -4787 +4787 @@
+// FIX: json_decode($response['data']) OR unserialize($response['data'], ['allowed_classes' => false])
 $response['data']['tpag_licence'] = unserialize( $response['data']['tpag_licence'] );
```

### 🟡 DESERIALIZE — `includes/admin/class-api.php:4791` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-api.php
+++ b/includes/admin/class-api.php
@@ -4791 +4791 @@
+// FIX: json_decode($response['data']) OR unserialize($response['data'], ['allowed_classes' => false])
 $response['data']['uichemy_licence'] = unserialize( $response['data']['uichemy_licence'] );
```

### 🟡 DESERIALIZE — `includes/admin/class-api.php:4795` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-api.php
+++ b/includes/admin/class-api.php
@@ -4795 +4795 @@
+// FIX: json_decode($response['data']) OR unserialize($response['data'], ['allowed_classes' => false])
 $response['data']['wdkit_licence'] = unserialize( $response['data']['wdkit_licence'] );
```

### 🟡 DESERIALIZE — `includes/admin/class-api.php:4804` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-api.php
+++ b/includes/admin/class-api.php
@@ -4804 +4804 @@
+// FIX: json_decode($response['data']) OR unserialize($response['data'], ['allowed_classes' => false])
 $response['data']['wdkit_licence_extra'] = unserialize( $response['data']['wdkit_licence_extra'] );
```

### 🟡 DESERIALIZE — `includes/admin/hooks/class-wdkit-preset-ajax.php:241` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/hooks/class-wdkit-preset-ajax.php
+++ b/includes/admin/hooks/class-wdkit-preset-ajax.php
@@ -241 +241 @@
+// FIX: json_decode($meta_val[0]) OR unserialize($meta_val[0], ['allowed_classes' => false])
 $meta_val[0] = maybe_unserialize( $meta_val[0] );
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

### 🟢 PATH_TRAVERSAL — `includes/admin/hooks/class-wdkit-widget-ajax.php:551` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches rename

**Suggested fix (diff):**

```diff
--- a/includes/admin/hooks/class-wdkit-widget-ajax.php
+++ b/includes/admin/hooks/class-wdkit-widget-ajax.php
@@ -551 +551 @@
+// FIX: sanitize_file_name( basename( $uploaded_file['file'] ) ) + base-dir containment check
 rename( $uploaded_file['file'], $widget_folder_u_r_l . '.' . $img_ext );
```

### 🟢 PATH_TRAVERSAL — `includes/admin/hooks/class-wdkit-widget-ajax.php:571` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches rename

**Suggested fix (diff):**

```diff
--- a/includes/admin/hooks/class-wdkit-widget-ajax.php
+++ b/includes/admin/hooks/class-wdkit-widget-ajax.php
@@ -571 +571 @@
+// FIX: sanitize_file_name( basename( $get_img ) ) + base-dir containment check
 rename( $get_img, $put_img );
```

### ⚪ SSRF — `includes/admin/class-api.php:465` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-api.php
+++ b/includes/admin/class-api.php
@@ -465 +465 @@
+			// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 			$response = wp_remote_post( $u_r_l . $name, $args );
```

### ⚪ RCE — `includes/admin/class-api.php:2819` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-api.php
+++ b/includes/admin/class-api.php
@@ -2819 +2819 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $callback ) + allowlist
 				return call_user_func( $callback, $data, $args );
```

## Cross-verified false positives

### ⚫ DESERIALIZE — `includes/admin/class-api.php:3336` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-api.php
+++ b/includes/admin/class-api.php
@@ -3336 +3336 @@
+// FIX: json_decode($meta_val[0]) OR unserialize($meta_val[0], ['allowed_classes' => false])
 $meta_val[0] = maybe_unserialize( $meta_val[0] );
```

### ⚫ DESERIALIZE — `includes/admin/class-api.php:3483` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-api.php
+++ b/includes/admin/class-api.php
@@ -3483 +3483 @@
+// FIX: json_decode($meta_val[0]) OR unserialize($meta_val[0], ['allowed_classes' => false])
 $meta_val[0] = maybe_unserialize( $meta_val[0] );
```

### ⚫ SSRF — `includes/admin/notices/class-wdkit-review-form.php:172` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/notices/class-wdkit-review-form.php
+++ b/includes/admin/notices/class-wdkit-review-form.php
@@ -172 +172 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post('https://api.wdesignkit.com/api/wp/userreview', [
```

### ⚫ SSRF — `includes/admin/class-api.php:2413` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-api.php
+++ b/includes/admin/class-api.php
@@ -2413 +2413 @@
+			// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 			$response = wp_remote_post( $theme_api_url, $args );
```

---

```
======================================
Round Summary

Target:          wdesignkit
Version:         2.6.1
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      18  FalsePositives(x-verified): 4
Root Cause:      $uploaded_file = wp_handle_upload( $image, array( 'test_form' => false ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

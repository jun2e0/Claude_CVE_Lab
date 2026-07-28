# Vulnerability Scan Report — `colibri-page-builder` v1.0.378

- Generated: 2026-07-28 01:52:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0b32361f0700837c5bf2806feeb47c9a237e0f41a7bc6c5ad1f3643340ba68c5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 4 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `src/OCDI/Helpers.php:405` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/src/OCDI/Helpers.php
+++ b/src/OCDI/Helpers.php
@@ -405 +405 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $content_file_info    = wp_handle_upload( $_FILES['content_file'], $upload_overrides );
```

### 🟠 FILE_UPLOAD — `src/OCDI/Helpers.php:407` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/src/OCDI/Helpers.php
+++ b/src/OCDI/Helpers.php
@@ -407 +407 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $widget_file_info     = wp_handle_upload( $_FILES['widget_file'], $upload_overrides );
```

### 🟠 FILE_UPLOAD — `src/OCDI/Helpers.php:409` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/src/OCDI/Helpers.php
+++ b/src/OCDI/Helpers.php
@@ -409 +409 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $customizer_file_info = wp_handle_upload( $_FILES['customizer_file'], $upload_overrides );
```

### 🟠 FILE_UPLOAD — `src/OCDI/Helpers.php:411` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/src/OCDI/Helpers.php
+++ b/src/OCDI/Helpers.php
@@ -411 +411 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $redux_file_info      = wp_handle_upload( $_FILES['redux_file'], $upload_overrides );
```

### 🟢 RCE — `extend-builder/api/api.php:42` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/extend-builder/api/api.php
+++ b/extend-builder/api/api.php
@@ -42 +42 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 call_user_func_array(array($this, $slug), array($data));
```

### 🟢 RCE — `extend-builder/api/api.php:50` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/extend-builder/api/api.php
+++ b/extend-builder/api/api.php
@@ -50 +50 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $class ) + allowlist
 call_user_func_array(array($class, $path[1]), array($data));
```

### 🔵 XSS — `src/PageBuilder.php:1500` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/PageBuilder.php
+++ b/src/PageBuilder.php
@@ -1500 +1500 @@
+		// FIX: esc_html( $wp_embed )   /* or esc_attr / wp_kses_post depending on context */
 		echo $wp_embed->autoembed($shortcode);
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/PageBuilder.php:292` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cp_open_in_customizer`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax openPageInCustomizer() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/PageBuilder.php:305` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cp_open_in_default_editor`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax openPageInDefaultEditor() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/License/ActivationForm.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:colibriwp-page-builder-maybe-install-pro`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax maybeInstallPRO() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/License/CheckForm.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:colibriwp-page-builder-check-license`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax callCheckLicenseEndpoint() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          colibri-page-builder
Version:         1.0.378
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 0
Root Cause:      $content_file_info    = wp_handle_upload( $_FILES['content_file'], $upload_overr
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

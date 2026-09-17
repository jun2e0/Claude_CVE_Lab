# Vulnerability Scan Report — `yatra` v3.0.15

- Generated: 2026-09-17 11:24:36Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ccc57dbbf8d4d9a8141cb42182c4c29d7105d62f8b3e43afbdd1c76f586909cd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🔶 axis_review | 33 |
| 🟣 authz_review | 1 |
| 🧭 sweep_review | 16 |
| 🟢 likely_true_positive_dataflow | 15 |
| 🔵 inconclusive_authgated | 4 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 5 |
| ⚫ likely_false_positive | 9 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `app/Controllers/CacheController.php:285` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches delete_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/app/Controllers/CacheController.php
+++ b/app/Controllers/CacheController.php
@@ -285 +285 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     delete_option('_transient_timeout_' . $key);
```

### 🟠 XSS — `app/Controllers/ToolsController.php:846` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/app/Controllers/ToolsController.php
+++ b/app/Controllers/ToolsController.php
@@ -846 +846 @@
+// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 echo $content;
```

### 🟡 DESERIALIZE — `app/Ajax/DirectAttributeQuery.php:56` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Ajax/DirectAttributeQuery.php
+++ b/app/Ajax/DirectAttributeQuery.php
@@ -56 +56 @@
+// FIX: json_decode($iconData) OR unserialize($iconData, ['allowed_classes' => false])
 $iconData = maybe_unserialize($attribute->icon);
```

### 🟡 SSRF — `app/Ajax/GeocodingAjax.php:151` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Ajax/GeocodingAjax.php
+++ b/app/Ajax/GeocodingAjax.php
@@ -151 +151 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($url, [
```

### 🟢 PRIVILEGE_ESCALATION — `app/Controllers/AuthController.php:383` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `set_role`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PRIVILEGE_ESCALATION candidate via dataflow [multi-hop]: taint reaches set_role

**Suggested fix (diff):**

```diff
--- a/app/Controllers/AuthController.php
+++ b/app/Controllers/AuthController.php
@@ -383 +383 @@
+// FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
 $user->set_role('yatra_customer');
```

### 🟢 AUTH_BYPASS — `app/Controllers/CustomerController.php:391` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_set_password`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches wp_set_password

**Suggested fix (diff):**

```diff
--- a/app/Controllers/CustomerController.php
+++ b/app/Controllers/CustomerController.php
@@ -391 +391 @@
+// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 wp_set_password($newPassword, $userId);
```

### 🟢 OPEN_REDIRECT — `app/Controllers/SampleDataController.php:96` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/app/Controllers/SampleDataController.php
+++ b/app/Controllers/SampleDataController.php
@@ -96 +96 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $result['message'], home_url() ) )
 wp_redirect(add_query_arg(['yatra_notice' => 'import_error', 'message' => urlencode($result['message'])], wp_get_referer()));
```

### 🟢 OPEN_REDIRECT — `app/Controllers/SampleDataController.php:111` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/app/Controllers/SampleDataController.php
+++ b/app/Controllers/SampleDataController.php
@@ -111 +111 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $result['message'], home_url() ) )
 wp_redirect(add_query_arg(['yatra_notice' => 'cleanup_error', 'message' => urlencode($result['message'])], wp_get_referer()));
```

### 🟢 LFI — `app/Controllers/ToolsController.php:839` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/Controllers/ToolsController.php
+++ b/app/Controllers/ToolsController.php
@@ -839 +839 @@
+// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 $content = file_get_contents($filePath);
```

### 🟢 HEADER_INJECTION — `app/Controllers/ToolsController.php:844` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/app/Controllers/ToolsController.php
+++ b/app/Controllers/ToolsController.php
@@ -844 +844 @@
+// FIX: strip CR/LF and sanitize before header( $content )
 header('Content-Length: ' . strlen($content));
```

### 🟢 PATH_TRAVERSAL — `app/Controllers/ToolsController.php:871` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/app/Controllers/ToolsController.php
+++ b/app/Controllers/ToolsController.php
@@ -871 +871 @@
+// FIX: sanitize_file_name( basename( $jobData['file_path'] ) ) + base-dir containment check
 @unlink($jobData['file_path']);
```

### 🟢 FILE_DELETE — `app/Controllers/ToolsController.php:871` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/app/Controllers/ToolsController.php
+++ b/app/Controllers/ToolsController.php
@@ -871 +871 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink($jobData['file_path']);
```

### 🟢 PATH_TRAVERSAL — `app/Controllers/ToolsController.php:1014` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/app/Controllers/ToolsController.php
+++ b/app/Controllers/ToolsController.php
@@ -1014 +1014 @@
+// FIX: sanitize_file_name( basename( $fileDeleted ) ) + base-dir containment check
 $fileDeleted = unlink($jobData['file_path']);
```

### 🟢 FILE_DELETE — `app/Controllers/ToolsController.php:1014` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/app/Controllers/ToolsController.php
+++ b/app/Controllers/ToolsController.php
@@ -1014 +1014 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 $fileDeleted = unlink($jobData['file_path']);
```

### 🟢 HEADER_INJECTION — `app/Controllers/TripDownloadController.php:259` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/app/Controllers/TripDownloadController.php
+++ b/app/Controllers/TripDownloadController.php
@@ -259 +259 @@
+// FIX: strip CR/LF and sanitize before header( $disposition )
 header('Content-Disposition: ' . $disposition . '; filename="' . $customFilename . '"');
```

### 🟢 PATH_TRAVERSAL — `app/Services/ExportImportService.php:1573` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $jobId)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/app/Services/ExportImportService.php
+++ b/app/Services/ExportImportService.php
@@ -1573 +1573 @@
+// FIX: sanitize_file_name( basename( $deleted ) ) + base-dir containment check
 $deleted = unlink($jobData['file_path']);
```

### 🟢 FILE_DELETE — `app/Services/ExportImportService.php:1573` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $jobId)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/app/Services/ExportImportService.php
+++ b/app/Services/ExportImportService.php
@@ -1573 +1573 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 $deleted = unlink($jobData['file_path']);
```

### 🟢 OPTIONS_WRITE — `app/Services/ExportImportService.php:1588` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $jobId)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/app/Services/ExportImportService.php
+++ b/app/Services/ExportImportService.php
@@ -1588 +1588 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option(self::JOB_OPTION_PREFIX . $jobId, $jobData, false);
```

### 🟢 PATH_TRAVERSAL — `app/Utils/Logger.php:126` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $context/$level/$message)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/app/Utils/Logger.php
+++ b/app/Utils/Logger.php
@@ -126 +126 @@
+// FIX: sanitize_file_name( basename( $logFile ) ) + base-dir containment check
 file_put_contents(self::$logFile, $logEntry, FILE_APPEND | LOCK_EX);
```

### 🔵 OPTIONS_WRITE — `app/Controllers/SetupWizardController.php:366` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/Controllers/SetupWizardController.php
+++ b/app/Controllers/SetupWizardController.php
@@ -366 +366 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('yatra_allow_usage_tracking', $allow_tracking);
```

### 🔵 OPTIONS_WRITE — `app/Controllers/SetupWizardController.php:459` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/Controllers/SetupWizardController.php
+++ b/app/Controllers/SetupWizardController.php
@@ -459 +459 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('yatra_enable_guest_booking', isset($_POST['enable_guest_booking']) && $_POST['enable_guest_booking'] === 'true');
```

### 🔵 OPTIONS_WRITE — `app/Controllers/SetupWizardController.php:460` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/Controllers/SetupWizardController.php
+++ b/app/Controllers/SetupWizardController.php
@@ -460 +460 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('yatra_booking_confirmation', isset($_POST['booking_confirmation']) && $_POST['booking_confirmation'] === 'true');
```

### 🔵 OPTIONS_WRITE — `app/Controllers/SetupWizardController.php:513` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/Controllers/SetupWizardController.php
+++ b/app/Controllers/SetupWizardController.php
@@ -513 +513 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('yatra_payment_test_mode', isset($_POST['payment_test_mode']) && $_POST['payment_test_mode'] === 'true');
```

### ⚪ AUTH_BYPASS — `app/Ajax/LoginAjax.php:304` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_set_auth_cookie`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/Ajax/LoginAjax.php
+++ b/app/Ajax/LoginAjax.php
@@ -304 +304 @@
+        // FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
         wp_set_auth_cookie($user->ID, $remember);
```

### ⚪ OPTIONS_WRITE — `app/Controllers/CacheController.php:430` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/Controllers/CacheController.php
+++ b/app/Controllers/CacheController.php
@@ -430 +430 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('yatra_cache_enabled', $enabled);
```

### ⚪ DESERIALIZE — `app/Controllers/DiscountController.php:303` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/Controllers/DiscountController.php
+++ b/app/Controllers/DiscountController.php
@@ -303 +303 @@
+        // FIX: json_decode($unser) OR unserialize($unser, ['allowed_classes' => false])
         $unser = maybe_unserialize($tripIds);
```

### ⚪ DESERIALIZE — `app/Controllers/TripController.php:919` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/Controllers/TripController.php
+++ b/app/Controllers/TripController.php
@@ -919 +919 @@
+            // FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
             $data = maybe_unserialize($revision->data);
```

### ⚪ DESERIALIZE — `app/Controllers/TripController.php:1018` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/Controllers/TripController.php
+++ b/app/Controllers/TripController.php
@@ -1018 +1018 @@
+                // FIX: json_decode($decoded) OR unserialize($decoded, ['allowed_classes' => false])
                 $decoded = maybe_unserialize($data[$field]);
```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Ajax/LoginAjax.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:yatra_ajax_login`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler handleAjaxLogin() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['yatra_login_action', 'yatra_login_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Ajax/GeocodingAjax.php:61` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Ajax/LoginAjax.php:203` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Core/Handlers/LoginPageHandler.php:98` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Controllers/SettingsController.php:1582` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=yatra_account_base, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Controllers/SetupWizardController.php:366` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=yatra_allow_usage_tracking, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Controllers/SetupWizardController.php:459` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=yatra_enable_guest_booking, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Controllers/SetupWizardController.php:460` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=yatra_booking_confirmation, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Controllers/SetupWizardController.php:508` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=yatra_from_name, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Controllers/SetupWizardController.php:509` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=yatra_from_email, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Controllers/SetupWizardController.php:510` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=yatra_email_from_name, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Controllers/SetupWizardController.php:511` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=yatra_email_from_address, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Controllers/SetupWizardController.php:513` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=yatra_payment_test_mode, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Migrations/SettingsMigration.php:115` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Migrations/MigrationProgress.php:1066` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=yatra_migration_rewrite_flushed_for_started_at, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Migrations/SettingsMigration.php:575` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=yatra_allow_guest_checkout, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Migrations/SettingsMigration.php:576` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=yatra_enable_guest_booking, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Migrations/SettingsMigration.php:613` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=yatra_payment_test_mode, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Migrations/SettingsMigration.php:625` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=yatra_enable_logging, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Migrations/SettingsMigration.php:656` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=yatra_email_template_booking, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Migrations/SettingsMigration.php:666` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=yatra_email_template_admin_new_booking, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Migrations/SettingsMigration.php:802` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=yatra_google_calendar_enabled, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Migrations/SettingsMigration.php:886` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=yatra_pro_license_key, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Migrations/SettingsMigration.php:889` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=yatra_pro_license_status, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Migrations/SettingsMigration.php:892` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=yatra_pro_license_expires, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Migrations/SettingsMigration.php:1292` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=yatra_payment_gateways, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Migrations/SettingsMigration.php:1584` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=yatra_enable_reviews, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Migrations/SettingsMigration.php:1602` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=yatra_auto_approve_reviews, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Migrations/SettingsMigration.php:1603` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=yatra_enable_review_moderation, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Services/InstallerService.php:601` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Services/InstallerService.php:632` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=yatra_from_email, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Services/InstallerService.php:636` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=yatra_from_name, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `app/Services/StatsUsage.php:444` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `app/PaymentGateways/AbstractPaymentGateway.php:203` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with != not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with != not hash_equals (HIGH) from RAW-BODY in makeRequest - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `?:0` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_nopriv_yatra_ajax_login -> handleAjaxLogin`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point wp_ajax_nopriv_yatra_ajax_login reaches handleAjaxLogin() with NO authorization guard, and that path touches setupUserSession() -> password/auth material. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `app\Controllers\AuthController.php:214` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST yatra/v1 /auth/login -> login`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST yatra/v1 /auth/login reaches login() with NO authorization guard, and that path touches credential meta. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `app\Blocks\ActivityBlock.php:38` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST yatra/v1 /auth/register -> register`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point REST yatra/v1 /auth/register reaches register() with NO authorization guard, and that path touches getId() -> getConfigFields() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `app\Controllers\AuthController.php:425` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST yatra/v1 /auth/resend-verification -> resendVerification`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST yatra/v1 /auth/resend-verification reaches resendVerification() with NO authorization guard, and that path touches credential meta. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `app\Controllers\BookingsController.php:640` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $this->namespace /bookings/(?P<id>\d+)/voucher -> downloadVoucher`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST $this->namespace /bookings/(?P<id>\d+)/voucher reaches downloadVoucher() with NO authorization guard, and that path touches download_voucher() -> isAvailable() -> getConfigFields() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `app\Controllers\BookingsController.php:701` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $this->namespace /bookings/(?P<id>\d+)/itinera -> downloadItinerary`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST $this->namespace /bookings/(?P<id>\d+)/itinera reaches downloadItinerary() with NO authorization guard, and that path touches download_itinerary() -> isAvailable() -> getConfigFields() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `app\Controllers\BookingSessionController.php:3701` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $this->namespace /booking/verify-email -> verify_email`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST $this->namespace /booking/verify-email reaches verify_email() with NO authorization guard, and that path touches updateStatus() -> updateCustomer() -> createOrLinkLoginAccount() -> password/auth material. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `app\Controllers\PaymentGatewayController.php:352` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $namespace / . $base . /gateways -> get_available_gateways`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST $namespace / . $base . /gateways reaches get_available_gateways() with NO authorization guard, and that path touches getForCheckout() -> getDescription() -> getConfigFields() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `app\Controllers\PaymentGatewayController.php:417` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $namespace / . $base . /create-intent -> create_payment_intent`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST $namespace / . $base . /create-intent reaches create_payment_intent() with NO authorization guard, and that path touches processPayment() -> createCustomer() -> createOrLinkLoginAccount() -> password/auth material. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `app\Controllers\PaymentGatewayController.php:534` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $namespace / . $base . /confirm -> confirm_payment`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST $namespace / . $base . /confirm reaches confirm_payment() with NO authorization guard, and that path touches isOffline() -> getConfigFields() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `app\Controllers\PaymentGatewayController.php:632` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $namespace / . $base . /webhook/(?P<gateway>[a -> handle_webhook`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST $namespace / . $base . /webhook/(?P<gateway>[a reaches handle_webhook() with NO authorization guard, and that path touches handleWebhook() -> createCustomer() -> createOrLinkLoginAccount() -> password/auth material. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `app\Controllers\PaymentGatewayController.php:654` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $namespace / . $base . /callback/(?P<gateway>[ -> handle_callback`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST $namespace / . $base . /callback/(?P<gateway>[ reaches handle_callback() with NO authorization guard, and that path touches isOffline() -> getConfigFields() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `app\Controllers\PaymentGatewayController.php:852` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $namespace / . $base . /(?P<payment_id>[\d]+)/ -> download_invoice`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST $namespace / . $base . /(?P<payment_id>[\d]+)/ reaches download_invoice() with NO authorization guard, and that path touches isAvailable() -> getConfigFields() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `app\Controllers\PaymentGatewayController.php:1152` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $namespace / . $base . /(?P<payment_id>[\d]+)/ -> download_voucher`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST $namespace / . $base . /(?P<payment_id>[\d]+)/ reaches download_voucher() with NO authorization guard, and that path touches isAvailable() -> getConfigFields() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `app\Controllers\PaymentGatewayController.php:1040` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $namespace /booking/(?P<booking_id>[\d]+)/invo -> download_booking_invoice`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST $namespace /booking/(?P<booking_id>[\d]+)/invo reaches download_booking_invoice() with NO authorization guard, and that path touches isAvailable() -> getConfigFields() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `app\Controllers\TripAvailabilityController.php:860` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $namespace /trips/(?P<trip_id>[\d]+)/available -> get_available_dates`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST $namespace /trips/(?P<trip_id>[\d]+)/available reaches get_available_dates() with NO authorization guard, and that path touches getAvailableDates() -> isAvailable() -> getConfigFields() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `app/Ajax/GeocodingAjax.php:89` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Ajax/GeocodingAjax.php
+++ b/app/Ajax/GeocodingAjax.php
@@ -89 +89 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($url, [
```

### ⚫ XSS — `templates/shortcodes/search.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/shortcodes/search.php
+++ b/templates/shortcodes/search.php
@@ -29 +29 @@
+                    // FIX: esc_html( $_GET['s'] )   /* or esc_attr / wp_kses_post depending on context */
                     value="<?php echo esc_attr(isset($_GET['s']) ? sanitize_text_field(wp_unslash($_GET['s'])) : ''); ?>"
```

### ⚫ XSS — `templates/shortcodes/search.php:55` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/shortcodes/search.php
+++ b/templates/shortcodes/search.php
@@ -55 +55 @@
+                                        // FIX: esc_html( $category )   /* or esc_attr / wp_kses_post depending on context */
                                         <option value="<?php echo esc_attr($category->slug); ?>" <?php selected(isset($_GET['category']) ? sanitize_text_field(wp_unslash($_GET['category'])) : '', $category->slug); ?>>
```

### ⚫ XSS — `templates/shortcodes/search.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/shortcodes/search.php
+++ b/templates/shortcodes/search.php
@@ -69 +69 @@
+                                        // FIX: esc_html( $destination )   /* or esc_attr / wp_kses_post depending on context */
                                         <option value="<?php echo esc_attr($destination->slug); ?>" <?php selected(isset($_GET['destination']) ? sanitize_text_field(wp_unslash($_GET['destination'])) : '', $destination->slug); ?>>
```

### ⚫ XSS — `templates/shortcodes/search.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/shortcodes/search.php
+++ b/templates/shortcodes/search.php
@@ -83 +83 @@
+                                        // FIX: esc_html( $activity )   /* or esc_attr / wp_kses_post depending on context */
                                         <option value="<?php echo esc_attr($activity->slug); ?>" <?php selected(isset($_GET['activity']) ? sanitize_text_field(wp_unslash($_GET['activity'])) : '', $activity->slug); ?>>
```

### ⚫ XSS — `templates/shortcodes/search.php:97` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/shortcodes/search.php
+++ b/templates/shortcodes/search.php
@@ -97 +97 @@
+                                        // FIX: esc_html( $difficulty )   /* or esc_attr / wp_kses_post depending on context */
                                         <option value="<?php echo esc_attr($difficulty->slug); ?>" <?php selected(isset($_GET['difficulty']) ? sanitize_text_field(wp_unslash($_GET['difficulty'])) : '', $difficulty->slug); ?>>
```

### ⚫ XSS — `templates/shortcodes/search.php:114` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/shortcodes/search.php
+++ b/templates/shortcodes/search.php
@@ -114 +114 @@
+                                        // FIX: esc_html( $_GET['price_min'] )   /* or esc_attr / wp_kses_post depending on context */
                                         value="<?php echo esc_attr(isset($_GET['price_min']) ? sanitize_text_field(wp_unslash((string) $_GET['price_min'])) : ''); ?>"
```

### ⚫ XSS — `templates/shortcodes/search.php:123` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/shortcodes/search.php
+++ b/templates/shortcodes/search.php
@@ -123 +123 @@
+                                        // FIX: esc_html( $_GET['price_max'] )   /* or esc_attr / wp_kses_post depending on context */
                                         value="<?php echo esc_attr(isset($_GET['price_max']) ? sanitize_text_field(wp_unslash((string) $_GET['price_max'])) : ''); ?>"
```

### ⚫ SSRF — `app/Ajax/GeocodingAjax.php:89` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). axis ssrf: SLASHED-REQUEST reaches an unvalidated wp_remote_* (no validation) from SLASHED-REQUEST in searchLocations, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          yatra
Version:         3.0.15
Finding:         options_write via delete_option
Status:          likely_true_positive
Candidates:      78  FalsePositives(x-verified): 9
Root Cause:      delete_option('_transient_timeout_' . $key);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

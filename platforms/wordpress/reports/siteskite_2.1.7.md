# Vulnerability Scan Report — `siteskite` v2.1.7

- Generated: 2026-09-17 13:36:58Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b25e6c00a441e051f52dbbf1224992a918a442a83237b17c1602844cf104e390`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🔶 axis_review | 31 |
| 🧭 sweep_review | 4 |
| 🟢 likely_true_positive_dataflow | 20 |
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 19 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `includes/API/RestAPI.php:1410` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/API/RestAPI.php
+++ b/includes/API/RestAPI.php
@@ -1410 +1410 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('siteskite_callback_url', $request->get_param('callback_url'));
```

### 🟠 OPTIONS_WRITE — `includes/Cron/RestAPI.php:1397` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/Cron/RestAPI.php
+++ b/includes/Cron/RestAPI.php
@@ -1397 +1397 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('siteskite_callback_url', $request->get_param('callback_url'));
```

### 🟠 HEADER_INJECTION — `includes/Mcp/McpServer.php:481` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [interprocedural (param $response)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/Mcp/McpServer.php
+++ b/includes/Mcp/McpServer.php
@@ -481 +481 @@
+            // FIX: strip CR/LF and sanitize before header( $response )
             $response->header('Access-Control-Allow-Origin', $origin);
```

### 🟠 PATH_TRAVERSAL — `includes/Mcp/UploadRest.php:45` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches file_put_contents with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/Mcp/UploadRest.php
+++ b/includes/Mcp/UploadRest.php
@@ -45 +45 @@
+        // FIX: sanitize_file_name( basename( $written ) ) + base-dir containment check
         $written = file_put_contents($path, $body);
```

### 🟢 LFI — `includes/Backup/Incremental/Impl/LocalManifestStore.php:44` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $id)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/Backup/Incremental/Impl/LocalManifestStore.php
+++ b/includes/Backup/Incremental/Impl/LocalManifestStore.php
@@ -44 +44 @@
+// FIX: use an allowlist; validate_file($path) and restrict to a known base dir
 return file_get_contents($path) ?: null;
```

### 🟢 FILE_DELETE — `includes/Cloud/GoogleDriveManager.php:597` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $temp_file)]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/includes/Cloud/GoogleDriveManager.php
+++ b/includes/Cloud/GoogleDriveManager.php
@@ -597 +597 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file($temp_file);
```

### 🟢 RCE — `includes/Mcp/AbilityRegistry.php:354` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $arguments/$name)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/Mcp/AbilityRegistry.php
+++ b/includes/Mcp/AbilityRegistry.php
@@ -354 +354 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 $result = call_user_func($tool['callback'], $arguments);
```

### 🟢 XSS — `includes/Mcp/AbilityRegistry.php:372` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $arguments/$name)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/Mcp/AbilityRegistry.php
+++ b/includes/Mcp/AbilityRegistry.php
@@ -372 +372 @@
+// FIX: esc_html( $text )   /* or esc_attr / wp_kses_post depending on context */
 $text = print_r($result, true);
```

### 🟢 LFI — `includes/Mcp/Admin/SkillsPage.php:82` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/Mcp/Admin/SkillsPage.php
+++ b/includes/Mcp/Admin/SkillsPage.php
@@ -82 +82 @@
+// FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
 $raw = file_get_contents($tmp);
```

### 🟢 OPTIONS_WRITE — `includes/Mcp/Audit/AuditLog.php:81` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $enabled)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/Mcp/Audit/AuditLog.php
+++ b/includes/Mcp/Audit/AuditLog.php
@@ -81 +81 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option(self::OPTION_ENABLED, $enabled ? '1' : '0', false);
```

### 🟢 HEADER_INJECTION — `includes/Mcp/McpServer.php:118` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/Mcp/McpServer.php
+++ b/includes/Mcp/McpServer.php
@@ -118 +118 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header('Allow', 'POST, DELETE, OPTIONS');
```

### 🟢 HEADER_INJECTION — `includes/Mcp/McpServer.php:157` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/Mcp/McpServer.php
+++ b/includes/Mcp/McpServer.php
@@ -157 +157 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header('Mcp-Session-Id', $session_id);
```

### 🟢 HEADER_INJECTION — `includes/Mcp/McpServer.php:177` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/Mcp/McpServer.php
+++ b/includes/Mcp/McpServer.php
@@ -177 +177 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header('Mcp-Session-Id', $session_id);
```

### 🟢 HEADER_INJECTION — `includes/Mcp/McpServer.php:485` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $response)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/Mcp/McpServer.php
+++ b/includes/Mcp/McpServer.php
@@ -485 +485 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header(
```

### 🟢 HEADER_INJECTION — `includes/Mcp/McpServer.php:489` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $response)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/Mcp/McpServer.php
+++ b/includes/Mcp/McpServer.php
@@ -489 +489 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header('Access-Control-Expose-Headers', 'Mcp-Session-Id');
```

### 🟢 OPTIONS_WRITE — `includes/Mcp/McpSettings.php:92` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $read_only)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/Mcp/McpSettings.php
+++ b/includes/Mcp/McpSettings.php
@@ -92 +92 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option(self::OPTION_READ_ONLY, $read_only ? '1' : '0', false);
```

### 🟢 OPTIONS_WRITE — `includes/Mcp/McpSettings.php:231` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $content/$enabled)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/Mcp/McpSettings.php
+++ b/includes/Mcp/McpSettings.php
@@ -231 +231 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option(self::OPTION_ENABLED, $enabled ? '1' : '0');
```

### 🟢 OPEN_REDIRECT — `includes/Mcp/OAuth/AuthorizePage.php:325` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [interprocedural (param $redirect_uri/$state)]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/Mcp/OAuth/AuthorizePage.php
+++ b/includes/Mcp/OAuth/AuthorizePage.php
@@ -325 +325 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $location, home_url() ) )
 wp_redirect($location, 302, 'SiteSkite');
```

### 🟢 OPTIONS_WRITE — `includes/Mcp/OAuth/Availability.php:27` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $enabled)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/Mcp/OAuth/Availability.php
+++ b/includes/Mcp/OAuth/Availability.php
@@ -27 +27 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option(self::OPTION_ENABLED, $enabled ? '1' : '0', false);
```

### 🟢 HEADER_INJECTION — `includes/Mcp/OAuth/Endpoints.php:328` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $payload)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/Mcp/OAuth/Endpoints.php
+++ b/includes/Mcp/OAuth/Endpoints.php
@@ -328 +328 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header('Cache-Control', 'no-store');
```

### 🟢 HEADER_INJECTION — `includes/Mcp/OAuth/Endpoints.php:334` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $payload)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/Mcp/OAuth/Endpoints.php
+++ b/includes/Mcp/OAuth/Endpoints.php
@@ -334 +334 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header('Access-Control-Allow-Origin', '*');
```

### 🟢 OPTIONS_WRITE — `includes/Mcp/UserContext.php:42` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $content/$enabled)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/Mcp/UserContext.php
+++ b/includes/Mcp/UserContext.php
@@ -42 +42 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option(self::OPTION_ENABLED, $enabled ? '1' : '0');
```

### 🟢 OPTIONS_WRITE — `includes/Mcp/UserContext.php:47` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $enabled)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/Mcp/UserContext.php
+++ b/includes/Mcp/UserContext.php
@@ -47 +47 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option(self::OPTION_ENABLED, $enabled ? '1' : '0');
```

### 🟢 OPTIONS_WRITE — `includes/Mcp/UserContext.php:51` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $content)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/Mcp/UserContext.php
+++ b/includes/Mcp/UserContext.php
@@ -51 +51 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option(self::OPTION_CONTENT, wp_kses_post($content));
```

### 🔵 XSS — `templates/admin-page.php:201` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/templates/admin-page.php
+++ b/templates/admin-page.php
@@ -201 +201 @@
+            // FIX: esc_html( $active_panel )   /* or esc_attr / wp_kses_post depending on context */
             class="siteskite-admin-panel<?php echo $active_panel === 'mcp' ? ' is-active' : ''; ?>"
```

### 🔵 XSS — `templates/admin-page.php:204` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/templates/admin-page.php
+++ b/templates/admin-page.php
@@ -204 +204 @@
+            // FIX: esc_html( $active_panel )   /* or esc_attr / wp_kses_post depending on context */
             <?php echo $active_panel === 'mcp' ? '' : ' hidden'; ?>
```

### ⚪ XSS — `includes/Mcp/Diagnostics.php:758` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Mcp/Diagnostics.php
+++ b/includes/Mcp/Diagnostics.php
@@ -758 +758 @@
+        // FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
         $url = add_query_arg('probe', $token, rest_url('siteskite/v1/diagnostics/echo'));
```

### ⚪ HEADER_INJECTION — `includes/Mcp/OAuth/Endpoints.php:313` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Mcp/OAuth/Endpoints.php
+++ b/includes/Mcp/OAuth/Endpoints.php
@@ -313 +313 @@
+            // FIX: strip CR/LF and sanitize before header( $response )
             $response->header('WWW-Authenticate', 'Bearer error="' . $code . '"');
```

### ⚪ LFI — `includes/Restore/RestoreManager.php:3293` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Restore/RestoreManager.php
+++ b/includes/Restore/RestoreManager.php
@@ -3293 +3293 @@
+        // FIX: use an allowlist; validate_file($path) and restrict to a known base dir
         require_once $path;
```

### ⚪ RCE — `includes/Restore/RestoreManager.php:3355` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Restore/RestoreManager.php
+++ b/includes/Restore/RestoreManager.php
@@ -3355 +3355 @@
+                    // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
                     $result = $this->pclzip->extract(\PCLZIP_OPT_PATH, $path);
```

### ⚪ RCE — `includes/Restore/RestoreManager.php:3357` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Restore/RestoreManager.php
+++ b/includes/Restore/RestoreManager.php
@@ -3357 +3357 @@
+                    // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
                     $result = $this->pclzip->extract(\PCLZIP_OPT_PATH, $path, \PCLZIP_OPT_BY_NAME, $entries);
```

### ⚪ RCE — `includes/Restore/RestoreManager.php:3359` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Restore/RestoreManager.php
+++ b/includes/Restore/RestoreManager.php
@@ -3359 +3359 @@
+                    // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
                     $result = $this->pclzip->extract(\PCLZIP_OPT_PATH, $path, \PCLZIP_OPT_BY_NAME, $entries);
```

### ⚪ FILE_DELETE — `includes/Restore/RestoreManager.php:4551` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Restore/RestoreManager.php
+++ b/includes/Restore/RestoreManager.php
@@ -4551 +4551 @@
+            // FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
             is_dir($path) ? $this->recursive_remove_directory($path) : wp_delete_file($path);
```

### ⚪ PATH_TRAVERSAL — `includes/Restore/RestoreManager.php:7094` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Restore/RestoreManager.php
+++ b/includes/Restore/RestoreManager.php
@@ -7094 +7094 @@
+        // FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
         @file_put_contents($path, (string) time());
```

### ⚪ FILE_DELETE — `includes/Restore/RestoreManager.php:7107` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Restore/RestoreManager.php
+++ b/includes/Restore/RestoreManager.php
@@ -7107 +7107 @@
+            // FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
             wp_delete_file($path);
```

### ⚪ PATH_TRAVERSAL — `includes/Restore/RestoreManager.php:7227` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Restore/RestoreManager.php
+++ b/includes/Restore/RestoreManager.php
@@ -7227 +7227 @@
+        // FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
         @file_put_contents($path, $content);
```

### ⚪ FILE_DELETE — `includes/Restore/RestoreManager.php:7237` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Restore/RestoreManager.php
+++ b/includes/Restore/RestoreManager.php
@@ -7237 +7237 @@
+            // FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
             wp_delete_file($path);
```

### ⚪ LFI — `includes/WPCanvas/WPCanvasController.php:5592` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/WPCanvas/WPCanvasController.php
+++ b/includes/WPCanvas/WPCanvasController.php
@@ -5592 +5592 @@
+        // FIX: use an allowlist; validate_file($logs) and restrict to a known base dir
         $logs = @file_get_contents($log_path);
```

### ⚪ PATH_TRAVERSAL — `includes/WPCanvas/WPCanvasController.php:6098` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/WPCanvas/WPCanvasController.php
+++ b/includes/WPCanvas/WPCanvasController.php
@@ -6098 +6098 @@
+        // FIX: sanitize_file_name( basename( $result ) ) + base-dir containment check
         $result = @file_put_contents($log_path, '');
```

### ⚪ XSS — `templates/admin-page.php:50` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/admin-page.php
+++ b/templates/admin-page.php
@@ -50 +50 @@
+                // FIX: esc_html( $active_panel )   /* or esc_attr / wp_kses_post depending on context */
                 class="siteskite-admin-panel-tab siteskite-admin-panel-tab--mcp<?php echo $active_panel === 'mcp' ? ' is-active' : ''; ?>"
```

### ⚪ XSS — `templates/admin-page.php:53` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/admin-page.php
+++ b/templates/admin-page.php
@@ -53 +53 @@
+                // FIX: esc_html( $active_panel )   /* or esc_attr / wp_kses_post depending on context */
                 aria-selected="<?php echo $active_panel === 'mcp' ? 'true' : 'false'; ?>"
```

### ⚪ XSS — `templates/admin-page.php:66` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/admin-page.php
+++ b/templates/admin-page.php
@@ -66 +66 @@
+                // FIX: esc_html( $active_panel )   /* or esc_attr / wp_kses_post depending on context */
                 class="siteskite-admin-panel-tab siteskite-admin-panel-tab--platform<?php echo $active_panel === 'platform' ? ' is-active' : ''; ?>"
```

### ⚪ XSS — `templates/admin-page.php:69` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/admin-page.php
+++ b/templates/admin-page.php
@@ -69 +69 @@
+                // FIX: esc_html( $active_panel )   /* or esc_attr / wp_kses_post depending on context */
                 aria-selected="<?php echo $active_panel === 'platform' ? 'true' : 'false'; ?>"
```

### ⚪ XSS — `templates/admin-page.php:84` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/admin-page.php
+++ b/templates/admin-page.php
@@ -84 +84 @@
+            // FIX: esc_html( $active_panel )   /* or esc_attr / wp_kses_post depending on context */
             class="siteskite-admin-panel<?php echo $active_panel === 'platform' ? ' is-active' : ''; ?>"
```

### ⚪ XSS — `templates/admin-page.php:87` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/admin-page.php
+++ b/templates/admin-page.php
@@ -87 +87 @@
+            // FIX: esc_html( $active_panel )   /* or esc_attr / wp_kses_post depending on context */
             <?php echo $active_panel === 'platform' ? '' : ' hidden'; ?>
```

### 🔶 XSS — `templates/admin-page.php:50` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/admin-page.php:53` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/admin-page.php:66` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/admin-page.php:69` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/admin-page.php:84` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/admin-page.php:87` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/admin-page.php:201` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/admin-page.php:204` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/partials/mcp-tab-abilities.php:28` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/Cloud/PCloudManager.php:1840` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in upload_file_streaming (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/Core/SiteSkiteSafetyCore.php:143` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in ensure_exists (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/Core/SiteSkiteSafetyCore.php:680` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in ensure_recovery_script_exists (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/Core/SiteSkiteSafetyCore.php:758` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in ensure_autologin_script_exists (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/Core/SiteSkiteSafetyCore.php:900` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in ensure_recovery_disable_script_exists (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/Core/SiteSkiteSafetyCore.php:979` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in ensure_recovery_status_script_exists (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/Restore/RestoreManager.php:9656` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in reconstruct_adaptive_files_with_provider (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Backup/Incremental/IncrementalStatus.php:71` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Cron/ExternalCronManager.php:197` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Mcp/Gutenberg/QueueStore.php:776` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/WPCanvas/Adapters/BeaverBuilderAdapter.php:87` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/WPCanvas/Adapters/BeaverBuilderAdapter.php:88` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=_draft, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/WPCanvas/Adapters/BricksAdapter.php:87` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/WPCanvas/Adapters/BricksAdapter.php:88` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=_draft, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/WPCanvas/Adapters/ElementorAdapter.php:89` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/WPCanvas/Adapters/ElementorAdapter.php:90` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/WPCanvas/Adapters/ElementorAdapter.php:97` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/WPCanvas/Adapters/ElementorAdapter.php:98` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/WPCanvas/EditorController.php:390` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/WPCanvas/PreviewTokenManager.php:221` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/Mcp/OAuth/BearerAuth.php:133` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with != not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with != not hash_equals (HIGH) from UNSLASHED-REQUEST in extract_token - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/Restore/RestoreManager.php:7712` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with != not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with != not hash_equals (HIGH) from REST-PARAM in collect_provider_credentials_for_restore - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\AWS\S3Manager.php:99` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST siteskite/v1 /upload -> handle_upload`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point REST siteskite/v1 /upload reaches handle_upload() with NO authorization guard, and that path touches mask_sensitive_url() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\Mcp\OAuth\Endpoints.php:50` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST self::REST_NAMESPACE /oauth/register -> handle_register`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST self::REST_NAMESPACE /oauth/register reaches handle_register() with NO authorization guard, and that path touches error() -> log() -> redact_string() -> password/auth material. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\Mcp\OAuth\Endpoints.php:101` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST self::REST_NAMESPACE /oauth/token -> handle_token`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST self::REST_NAMESPACE /oauth/token reaches handle_token() with NO authorization guard, and that path touches error() -> log() -> redact_string() -> password/auth material. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `includes\Mcp\Admin\ConnectedAppsPage.php:86` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST self::REST_NAMESPACE /oauth/revoke -> handle_revoke`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point REST self::REST_NAMESPACE /oauth/revoke reaches handle_revoke() with NO authorization guard, and that path touches error() -> log() -> redact_string() -> password/auth material. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/API/FallbackAPI.php:118` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/API/FallbackAPI.php
+++ b/includes/API/FallbackAPI.php
@@ -118 +118 @@
+        // FIX: use an allowlist; validate_file($json_input) and restrict to a known base dir
         $json_input = file_get_contents('php://input');
```

### ⚫ SSRF — `includes/Auth/AuthManager.php:153` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Auth/AuthManager.php
+++ b/includes/Auth/AuthManager.php
@@ -153 +153 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($validation_url, [
```

### ⚫ SSRF — `includes/Auth/AuthManager.php:192` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Auth/AuthManager.php
+++ b/includes/Auth/AuthManager.php
@@ -192 +192 @@
+// FIX: wp_http_validate_url( $link_response ) + host allowlist before the request
 $link_response = wp_remote_post(self::LINK_SITE_ENDPOINT, [
```

### ⚫ PRIVILEGE_ESCALATION — `includes/WPCanvas/WPCanvasController.php:4043` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_insert_user_role`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PRIVILEGE_ESCALATION candidate via dataflow [multi-hop]: taint reaches wp_insert_user_role

**Suggested fix (diff):**

```diff
--- a/includes/WPCanvas/WPCanvasController.php
+++ b/includes/WPCanvas/WPCanvasController.php
@@ -4043 +4043 @@
+// FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
 $updated_user_id = wp_update_user($user_data);
```

### ⚫ SSRF — `includes/Core/AutoLoginController.php:219` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). axis ssrf: STORED(2nd-order) reaches an unvalidated wp_remote_* (no validation) from STORED(2nd-order) in maybe_auto_login, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          siteskite
Version:         2.1.7
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      80  FalsePositives(x-verified): 5
Root Cause:      update_option('siteskite_callback_url', $request->get_param('callback_url'));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

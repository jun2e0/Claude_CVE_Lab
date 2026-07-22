# Vulnerability Scan Report — `metasync` v2.6.18

- Generated: 2026-07-22 07:10:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `14eb15fe55e0d92c1af1b9ddf0d6c378f218eaa2271082a50f8d8fc58ec607a9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 6 |
| 🔵 inconclusive_authgated | 9 |
| 🟣 authz_review | 12 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 51 |

## Findings (candidates / confirmed)

### 🟠 LFI — `google-index/class-google-index-admin.php:151` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/google-index/class-google-index-admin.php
+++ b/google-index/class-google-index-admin.php
@@ -151 +151 @@
+            // FIX: use an allowlist; validate_file($uploaded_json) and restrict to a known base dir
             $uploaded_json = file_get_contents($_FILES['google_index_service_account_file']['tmp_name']);
```

### 🟠 XSS — `wp-mcp-server/mcp-http-bridge.php:129` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-mcp-server/mcp-http-bridge.php
+++ b/wp-mcp-server/mcp-http-bridge.php
@@ -129 +129 @@
+	// FIX: esc_html( $host )   /* or esc_attr / wp_kses_post depending on context */
 	echo "Listening on http://{$host}:{$port}\n";
```

### 🟠 HEADER_INJECTION — `wp-mcp-server/mcp-http-bridge.php:379` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/wp-mcp-server/mcp-http-bridge.php
+++ b/wp-mcp-server/mcp-http-bridge.php
@@ -379 +379 @@
+		// FIX: strip CR/LF and sanitize before header( $origin )
 		header('Access-Control-Allow-Origin: ' . $origin);
```

### 🟡 SSRF — `public/class-metasync-rest-api.php:3089` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/class-metasync-rest-api.php
+++ b/public/class-metasync-rest-api.php
@@ -3089 +3089 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($api_domain . '/api/token/', array(
```

### 🟡 SSRF — `public/class-metasync-rest-api.php:4243` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/class-metasync-rest-api.php
+++ b/public/class-metasync-rest-api.php
@@ -4243 +4243 @@
+// FIX: wp_http_validate_url( $probe ) + host allowlist before the request
 $probe = wp_remote_get(
```

### 🟢 OPEN_REDIRECT — `includes/class-metasync-connect-manager.php:1048` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-connect-manager.php
+++ b/includes/class-metasync-connect-manager.php
@@ -1048 +1048 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
 wp_redirect($redirect_url);
```

### 🟢 XSS — `schema-markup/class-metasync-schema-markup.php:1901` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/schema-markup/class-metasync-schema-markup.php
+++ b/schema-markup/class-metasync-schema-markup.php
@@ -1901 +1901 @@
+// FIX: esc_html( $otto_persisted_jsonld )   /* or esc_attr / wp_kses_post depending on context */
 echo str_replace('</', '<\/', $otto_persisted_jsonld); // phpcs:ignore WordPress.Security.EscapeOutput -- persisted JSON-LD string, only `</` escaped for safe embedding
```

### 🟢 HEADER_INJECTION — `wp-mcp-server/class-metasync-mcp-server.php:180` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/wp-mcp-server/class-metasync-mcp-server.php
+++ b/wp-mcp-server/class-metasync-mcp-server.php
@@ -180 +180 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header('Retry-After', (string) $retry_after);
```

### 🟢 PATH_TRAVERSAL — `wp-mcp-server/mcp-http-bridge.php:167` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/wp-mcp-server/mcp-http-bridge.php
+++ b/wp-mcp-server/mcp-http-bridge.php
@@ -167 +167 @@
+// FIX: sanitize_file_name( basename( $client ) ) + base-dir containment check
 fwrite($client, $response);
```

### 🟢 PATH_TRAVERSAL — `wp-mcp-server/mcp-stdio-bridge.php:201` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $id/$params)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/wp-mcp-server/mcp-stdio-bridge.php
+++ b/wp-mcp-server/mcp-stdio-bridge.php
@@ -201 +201 @@
+// FIX: sanitize_file_name( basename( $client_info ) ) + base-dir containment check
 fwrite(STDERR, "Client connected: " . json_encode($client_info) . "\n");
```

### 🟢 PATH_TRAVERSAL — `wp-mcp-server/mcp-stdio-bridge.php:260` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $id/$params)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/wp-mcp-server/mcp-stdio-bridge.php
+++ b/wp-mcp-server/mcp-stdio-bridge.php
@@ -260 +260 @@
+// FIX: sanitize_file_name( basename( $tool_name ) ) + base-dir containment check
 fwrite(STDERR, "Calling tool: $tool_name\n");
```

### 🔵 XSS — `custom-pages/class-metasync-custom-pages.php:224` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/custom-pages/class-metasync-custom-pages.php
+++ b/custom-pages/class-metasync-custom-pages.php
@@ -224 +224 @@
+            // FIX: esc_html( $html_enabled )   /* or esc_attr / wp_kses_post depending on context */
             <div id="metasync-html-controls" style="<?php echo $html_enabled ? '' : 'display:none;'; ?>">
```

### 🔵 LFI — `custom-pages/class-metasync-custom-pages.php:347` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/custom-pages/class-metasync-custom-pages.php
+++ b/custom-pages/class-metasync-custom-pages.php
@@ -347 +347 @@
+                // FIX: use an allowlist; validate_file($html_content) and restrict to a known base dir
                 $html_content = file_get_contents($file['tmp_name']);
```

### 🔵 XSS — `custom-pages/class-metasync-custom-pages.php:461` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/custom-pages/class-metasync-custom-pages.php
+++ b/custom-pages/class-metasync-custom-pages.php
@@ -461 +461 @@
+        // FIX: esc_html( $html_content )   /* or esc_attr / wp_kses_post depending on context */
         echo $html_content;
```

### 🔵 LFI — `custom-pages/class-metasync-custom-pages.php:529` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/custom-pages/class-metasync-custom-pages.php
+++ b/custom-pages/class-metasync-custom-pages.php
@@ -529 +529 @@
+        // FIX: use an allowlist; validate_file($html_content) and restrict to a known base dir
         $html_content = @file_get_contents($file['tmp_name']);
```

### 🔵 LFI — `includes/class-metasync-admin-ajax.php:758` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-admin-ajax.php
+++ b/includes/class-metasync-admin-ajax.php
@@ -758 +758 @@
+                // FIX: use an allowlist; validate_file($file_contents) and restrict to a known base dir
                 $file_contents = file_get_contents($tmp_name);
```

### 🔵 XSS — `includes/class-metasync-admin-pages.php:993` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-admin-pages.php
+++ b/includes/class-metasync-admin-pages.php
@@ -993 +993 @@
+                                // FIX: esc_html( $indefinite )   /* or esc_attr / wp_kses_post depending on context */
                                 <strong>✅ Success!</strong> Debug mode has been enabled<?php echo $indefinite ? ' indefinitely' : ' for 24 hours'; ?>.
```

### 🔵 XSS — `includes/class-metasync-debug-manager.php:639` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-debug-manager.php
+++ b/includes/class-metasync-debug-manager.php
@@ -639 +639 @@
+                    // FIX: esc_html( $wp_debug )   /* or esc_attr / wp_kses_post depending on context */
                     <li>WP_DEBUG: <?php echo $wp_debug ? '✅ Enabled' : '❌ Disabled'; ?></li>
```

### 🔵 RCE — `includes/class-metasync-opengraph.php:388` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-opengraph.php
+++ b/includes/class-metasync-opengraph.php
@@ -388 +388 @@
+                // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
                 $value = call_user_func($sanitize_callback, $_POST[$field]);
```

### 🔵 XSS — `schema-markup/class-metasync-schema-markup.php:161` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/schema-markup/class-metasync-schema-markup.php
+++ b/schema-markup/class-metasync-schema-markup.php
@@ -161 +161 @@
+            // FIX: esc_html( $schema_enabled )   /* or esc_attr / wp_kses_post depending on context */
             <div class="schema-types-container" style="<?php echo $schema_enabled ? '' : 'display: none;'; ?>">
```

### ⚪ XSS — `includes/class-metasync-settings-registration.php:612` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -612 +612 @@
+                // FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<option value="auto"' . selected($value, 'auto', false) . '>Auto (Recommended)</option>';
```

### ⚪ XSS — `includes/class-metasync-settings-registration.php:613` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -613 +613 @@
+                // FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<option value="buffer"' . selected($value, 'buffer', false) . '>Buffer Mode (Faster)</option>';
```

### ⚪ XSS — `includes/class-metasync-settings-registration.php:614` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -614 +614 @@
+                // FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<option value="http"' . selected($value, 'http', false) . '>HTTP Mode (Safer)</option>';
```

### ⚪ XSS — `views/metasync-add-redirection.php:258` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/metasync-add-redirection.php
+++ b/views/metasync-add-redirection.php
@@ -258 +258 @@
+    // FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
     <h1><?php echo (isset($_GET['action']) && $_GET['action'] == 'edit') ? 'Edit Redirection' : 'Add Redirection'; ?></h1>
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-metasync-admin.php:289` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:metasync_save_hosting_cache_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax ajax_save_hosting_cache_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-metasync-admin.php:293` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:metasync_save_object_cache_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax ajax_save_object_cache_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-metasync-admin.php:359` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:metasync_run_db_cleanup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax ajax_run_db_cleanup() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-metasync-admin.php:360` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:metasync_save_db_cleanup_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax ajax_save_db_cleanup_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-metasync-dev-panel.php:71` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:metasync_update_dev_password`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_update_dev_password() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-metasync-otto-debug.php:46` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:metasync_otto_debug_clear_cache`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_clear_otto_cache() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-metasync-otto-debug.php:51` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:metasync_otto_debug_test_db_permissions`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_test_db_permissions() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `google-index/class-google-index-admin.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:meta_sync_save_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax process_google_index_settings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `google-index/class-google-index-admin.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:meta_sync_save_seo_controls`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax process_google_index_settings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-metasync-opengraph.php:116` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sample-permalink`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax check_slug_change() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-metasync-review-notice.php:75` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:metasync_dismiss_review_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-metasync-review-notice.php:76` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:metasync_remind_later_review_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_remind_later() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `wp-mcp-server/mcp-http-bridge.php:205` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/wp-mcp-server/mcp-http-bridge.php
+++ b/wp-mcp-server/mcp-http-bridge.php
@@ -205 +205 @@
+	// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 	$request_body = file_get_contents('php://input');
```

### ⚫ PATH_TRAVERSAL — `custom-pages/class-metasync-custom-pages.php:538` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches unlink, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/custom-pages/class-metasync-custom-pages.php
+++ b/custom-pages/class-metasync-custom-pages.php
@@ -538 +538 @@
+        // FIX: sanitize_file_name( basename( $file['tmp_name'] ) ) + base-dir containment check
         @unlink($file['tmp_name']);
```

### ⚫ XSS — `admin/class-metasync-admin.php:2073` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-metasync-admin.php
+++ b/admin/class-metasync-admin.php
@@ -2073 +2073 @@
+                                       // FIX: esc_html( $_GET['url'] )   /* or esc_attr / wp_kses_post depending on context */
                                        value="<?php echo isset($_GET['url']) ? esc_attr(urldecode(sanitize_text_field(wp_unslash($_GET['url'])))) : ''; ?>"
```

### ⚫ XSS — `admin/class-metasync-admin.php:3899` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-metasync-admin.php
+++ b/admin/class-metasync-admin.php
@@ -3899 +3899 @@
+                            // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="hidden" name="page" value="<?php echo esc_attr($_GET['page']); ?>">
```

### ⚫ XSS — `admin/class-metasync-admin.php:3987` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-metasync-admin.php
+++ b/admin/class-metasync-admin.php
@@ -3987 +3987 @@
+                                // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <a href="?page=<?php echo esc_attr($_GET['page']); ?>&paged=<?php echo intval( $page ) - 1; ?><?php echo esc_html( $this->build_filter_query_string($filters) ); ?>" class="sync-pagination-btn">‹</a>
```

### ⚫ XSS — `admin/class-metasync-admin.php:3991` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-metasync-admin.php
+++ b/admin/class-metasync-admin.php
@@ -3991 +3991 @@
+                                // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <a href="?page=<?php echo esc_attr($_GET['page']); ?>&paged=<?php echo intval( $i ); ?><?php echo esc_html( $this->build_filter_query_string($filters) ); ?>"
```

### ⚫ XSS — `admin/class-metasync-admin.php:3996` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-metasync-admin.php
+++ b/admin/class-metasync-admin.php
@@ -3996 +3996 @@
+                                // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <a href="?page=<?php echo esc_attr($_GET['page']); ?>&paged=<?php echo intval( $page ) + 1; ?><?php echo esc_html( $this->build_filter_query_string($filters) ); ?>" class="sync-pagination-btn">›</a>
```

### ⚫ XSS — `admin/class-metasync-otto-debug.php:858` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-metasync-otto-debug.php
+++ b/admin/class-metasync-otto-debug.php
@@ -858 +858 @@
+                            // FIX: esc_html( $host )   /* or esc_attr / wp_kses_post depending on context */
                             <?php echo esc_html($host); ?>: <?php echo $detected ? '✓' : '✗'; ?>
```

### ⚫ XSS — `admin/class-metasync-seo-health.php:299` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-metasync-seo-health.php
+++ b/admin/class-metasync-seo-health.php
@@ -299 +299 @@
+			// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="page" value="<?php echo esc_attr($_GET['page'] ?? ''); ?>" />
```

### ⚫ XSS — `custom-pages/class-metasync-custom-pages.php:264` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/custom-pages/class-metasync-custom-pages.php
+++ b/custom-pages/class-metasync-custom-pages.php
@@ -264 +264 @@
-                              echo htmlspecialchars($html_content, ENT_QUOTES, 'UTF-8'); 
+                              // FIX: esc_html( $html_content )   /* or esc_attr / wp_kses_post depending on context */
+                              echo htmlspecialchars($html_content, ENT_QUOTES, 'UTF-8');
```

### ⚫ XSS — `custom-pages/class-metasync-custom-pages.php:356` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/custom-pages/class-metasync-custom-pages.php
+++ b/custom-pages/class-metasync-custom-pages.php
@@ -356 +356 @@
+                        // FIX: esc_html( $file['name'] )   /* or esc_attr / wp_kses_post depending on context */
                         echo '<p><strong>Success!</strong> HTML file "' . esc_html($file['name']) . '" uploaded and saved.</p>';
```

### ⚫ XSS — `custom-pages/class-metasync-custom-pages.php:363` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/custom-pages/class-metasync-custom-pages.php
+++ b/custom-pages/class-metasync-custom-pages.php
@@ -363 +363 @@
+                        // FIX: esc_html( $file['name'] )   /* or esc_attr / wp_kses_post depending on context */
                         echo '<p><strong>Error:</strong> Could not read HTML file "' . esc_html($file['name']) . '". Please try again.</p>';
```

### ⚫ XSS — `includes/class-metasync-admin-pages.php:1421` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-admin-pages.php
+++ b/includes/class-metasync-admin-pages.php
@@ -1421 +1421 @@
+                        // FIX: esc_html( $_GET['message'] )   /* or esc_attr / wp_kses_post depending on context */
                         <p><strong>❌ Error!</strong> Failed to save plugin access roles. <?php echo isset($_GET['message']) ? esc_html(urldecode($_GET['message'])) : 'Please try again.'; ?></p>
```

### ⚫ XSS — `includes/class-metasync-admin-pages.php:2066` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-admin-pages.php
+++ b/includes/class-metasync-admin-pages.php
@@ -2066 +2066 @@
+                            // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="hidden" name="page" value="<?php echo esc_attr($_GET['page']); ?>">
```

### ⚫ XSS — `includes/class-metasync-admin-pages.php:2140` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-admin-pages.php
+++ b/includes/class-metasync-admin-pages.php
@@ -2140 +2140 @@
+                                // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <a href="?page=<?php echo esc_attr($_GET['page']); ?>&paged=<?php echo intval( $page ) - 1; ?><?php echo esc_html( $this->build_filter_query_string($filters) ); ?>" class="sync-pagination-btn">‹</a>
```

### ⚫ XSS — `includes/class-metasync-admin-pages.php:2144` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-admin-pages.php
+++ b/includes/class-metasync-admin-pages.php
@@ -2144 +2144 @@
+                                // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <a href="?page=<?php echo esc_attr($_GET['page']); ?>&paged=<?php echo intval( $i ); ?><?php echo esc_html( $this->build_filter_query_string($filters) ); ?>"
```

### ⚫ XSS — `includes/class-metasync-admin-pages.php:2149` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-admin-pages.php
+++ b/includes/class-metasync-admin-pages.php
@@ -2149 +2149 @@
+                                // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <a href="?page=<?php echo esc_attr($_GET['page']); ?>&paged=<?php echo intval( $page ) + 1; ?><?php echo esc_html( $this->build_filter_query_string($filters) ); ?>" class="sync-pagination-btn">›</a>
```

### ⚫ XSS — `includes/class-metasync-otto-cache-manager.php:305` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-otto-cache-manager.php
+++ b/includes/class-metasync-otto-cache-manager.php
@@ -305 +305 @@
+                    // FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
                     echo '✅ <strong>Success!</strong> Cleared cache for URL: <code>' . esc_html($url) . '</code> (' . intval( $cleared_count ) . ' entries)';
```

### ⚫ XSS — `includes/class-metasync-otto-cache-manager.php:354` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-otto-cache-manager.php
+++ b/includes/class-metasync-otto-cache-manager.php
@@ -354 +354 @@
+                                       // FIX: esc_html( $_GET['url'] )   /* or esc_attr / wp_kses_post depending on context */
                                        value="<?php echo isset($_GET['url']) ? esc_attr(urldecode(sanitize_text_field($_GET['url']))) : ''; ?>"
```

### ⚫ XSS — `includes/class-metasync-settings-registration.php:564` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -564 +564 @@
+                // FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
                 printf('<input type="text" size="40" value = "'.esc_attr($value).'" name="' . $option_key . '[general][otto_pixel_uuid]"/>');
```

### ⚫ XSS — `includes/class-metasync-settings-registration.php:615` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -615 +615 @@
+                // FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<option value="disable_otto"' . selected($value, 'disable_otto', false) . '>Disable ' . esc_html($whitelabel_otto_name) . ' when WP Rocket is active</option>';
```

### ⚫ XSS — `includes/class-metasync-settings-registration.php:1168` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -1168 +1168 @@
+            // FIX: esc_html( $option_key )   /* or esc_attr / wp_kses_post depending on context */
             printf('<input type="text" name="' . $option_key . '[general][white_label_plugin_name]" value="' . esc_attr($value) . '" maxlength="18" />');
```

### ⚫ XSS — `includes/class-metasync-settings-registration.php:1180` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -1180 +1180 @@
+                // FIX: esc_html( $option_key )   /* or esc_attr / wp_kses_post depending on context */
                 printf('<input type="text" name="' . $option_key . '[general][whitelabel_otto_name]" value="' . esc_attr($value) . '" />');
```

### ⚫ XSS — `includes/class-metasync-settings-registration.php:1194` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -1194 +1194 @@
+                // FIX: esc_html( $option_key )   /* or esc_attr / wp_kses_post depending on context */
                 printf('<input type="url" name="' . $option_key . '[whitelabel][logo_light]" value="' . esc_attr($value) . '" size="60" />');
```

### ⚫ XSS — `includes/class-metasync-settings-registration.php:1207` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -1207 +1207 @@
+                // FIX: esc_html( $option_key )   /* or esc_attr / wp_kses_post depending on context */
                 printf('<input type="url" name="' . $option_key . '[whitelabel][logo_dark]" value="' . esc_attr($value) . '" size="60" />');
```

### ⚫ XSS — `includes/class-metasync-settings-registration.php:1220` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -1220 +1220 @@
+                // FIX: esc_html( $option_key )   /* or esc_attr / wp_kses_post depending on context */
                 printf('<input type="url" name="' . $option_key . '[whitelabel][domain]" value="' . esc_attr($value) . '" size="60" />');
```

### ⚫ XSS — `includes/class-metasync-settings-registration.php:1231` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -1231 +1231 @@
-                printf('<input type="text" name="' . $option_key . '[general][white_label_plugin_description]" value="' . esc_attr($value) . '" />');      
+                // FIX: esc_html( $option_key )   /* or esc_attr / wp_kses_post depending on context */
+                printf('<input type="text" name="' . $option_key . '[general][white_label_plugin_description]" value="' . esc_attr($value) . '" />');
```

### ⚫ XSS — `includes/class-metasync-settings-registration.php:1242` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -1242 +1242 @@
-            printf('<input type="text" name="' . $option_key . '[general][white_label_plugin_author]" value="' . esc_attr($value) . '" />');  
+            // FIX: esc_html( $option_key )   /* or esc_attr / wp_kses_post depending on context */
+            printf('<input type="text" name="' . $option_key . '[general][white_label_plugin_author]" value="' . esc_attr($value) . '" />');
```

### ⚫ XSS — `includes/class-metasync-settings-registration.php:1255` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -1255 +1255 @@
+                // FIX: esc_html( $option_key )   /* or esc_attr / wp_kses_post depending on context */
                 printf('<input type="text" name="%s" value="%s" />',  esc_attr($option_key . '[general][white_label_plugin_author_uri]'),  esc_attr($value) );
```

### ⚫ XSS — `includes/class-metasync-settings-registration.php:1266` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -1266 +1266 @@
+                // FIX: esc_html( $option_key )   /* or esc_attr / wp_kses_post depending on context */
                 printf('<input type="text" name="' . $option_key . '[general][white_label_plugin_uri]" value="' . esc_attr($value) . '" />');
```

### ⚫ XSS — `includes/class-metasync-settings-registration.php:1282` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -1282 +1282 @@
+                    // FIX: esc_html( $option_key )   /* or esc_attr / wp_kses_post depending on context */
                     printf('<input type="text" name="' . $option_key . '[general][white_label_plugin_menu_slug]" value="' . esc_attr($value) . '" placeholder="hip-advanced-seo" />');
```

### ⚫ XSS — `includes/class-metasync-settings-registration.php:1293` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -1293 +1293 @@
+                    // FIX: esc_html( $option_key )   /* or esc_attr / wp_kses_post depending on context */
                     printf('<input type="text" name="' . $option_key . '[general][white_label_plugin_menu_icon]" value="' . esc_attr($value) . '" />');
```

### ⚫ XSS — `includes/class-metasync-settings-registration.php:1361` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -1361 +1361 @@
+                // FIX: esc_html( $option_key )   /* or esc_attr / wp_kses_post depending on context */
                 printf('<input type="password" name="' . $option_key . '[whitelabel][settings_password]" value="' . esc_attr($value) . '" size="30" autocomplete="new-password" />');
```

### ⚫ XSS — `includes/class-metasync-settings-registration.php:1375` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -1375 +1375 @@
+                // FIX: esc_html( $option_key )   /* or esc_attr / wp_kses_post depending on context */
                 printf('<input type="email" name="' . $option_key . '[whitelabel][recovery_email]" value="' . esc_attr($value) . '" size="30" autocomplete="email" %s />', $has_password ? 'required' : '');
```

### ⚫ XSS — `includes/class-metasync-settings-registration.php:1439` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -1439 +1439 @@
+                // FIX: esc_html( $option_key )   /* or esc_attr / wp_kses_post depending on context */
                 printf('<input type="text" name="' . $option_key . '[schema][org_name]" value="%s" size="40" placeholder="Your organization name" />', esc_attr($value));
```

### ⚫ XSS — `includes/class-metasync-settings-registration.php:1451` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -1451 +1451 @@
+                // FIX: esc_html( $option_key )   /* or esc_attr / wp_kses_post depending on context */
                 printf('<input type="url" name="' . $option_key . '[schema][org_url]" value="%s" size="40" placeholder="https://example.com" />', esc_attr($value));
```

### ⚫ XSS — `includes/class-metasync-settings-registration.php:1463` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -1463 +1463 @@
+                // FIX: esc_html( $option_key )   /* or esc_attr / wp_kses_post depending on context */
                 printf('<input type="url" name="' . $option_key . '[schema][org_logo]" value="%s" size="40" placeholder="https://example.com/logo.png" />', esc_attr($value));
```

### ⚫ XSS — `includes/class-metasync-settings-registration.php:1475` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -1475 +1475 @@
+                // FIX: esc_html( $option_key )   /* or esc_attr / wp_kses_post depending on context */
                 printf('<input type="text" name="' . $option_key . '[schema][org_contact_telephone]" value="%s" size="30" placeholder="+1-555-1234" />', esc_attr($value));
```

### ⚫ XSS — `includes/class-metasync-settings-registration.php:1487` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -1487 +1487 @@
+                // FIX: esc_html( $option_key )   /* or esc_attr / wp_kses_post depending on context */
                 printf('<input type="text" name="' . $option_key . '[schema][org_contact_type]" value="%s" size="30" placeholder="customer support" />', esc_attr($value));
```

### ⚫ XSS — `includes/class-metasync-settings-registration.php:1499` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -1499 +1499 @@
+                // FIX: esc_html( $option_key )   /* or esc_attr / wp_kses_post depending on context */
                 printf('<textarea name="' . $option_key . '[schema][org_same_as]" rows="4" cols="50" placeholder="One URL per line&#10;https://facebook.com/...&#10;https://twitter.com/...">%s</textarea>', esc_textarea($value));
```

### ⚫ XSS — `includes/class-metasync-settings-registration.php:1521` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -1521 +1521 @@
+                // FIX: esc_html( $option_key )   /* or esc_attr / wp_kses_post depending on context */
                 printf('<input type="text" name="' . $option_key . '[schema][website_name]" value="%s" size="40" placeholder="Your website name" />', esc_attr($value));
```

### ⚫ XSS — `includes/class-metasync-settings-registration.php:1533` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -1533 +1533 @@
+                // FIX: esc_html( $option_key )   /* or esc_attr / wp_kses_post depending on context */
                 printf('<input type="url" name="' . $option_key . '[schema][website_url]" value="%s" size="40" placeholder="https://example.com" />', esc_attr($value));
```

### ⚫ XSS — `includes/class-metasync-settings-registration.php:1627` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -1627 +1627 @@
+                // FIX: esc_html( $option_key )   /* or esc_attr / wp_kses_post depending on context */
                 printf( '<input type="text" id="baidu_site_verification" name="' . $option_key . '[searchengines][baidu_site_verification]" value="%s" size="50" />', esc_attr( $value ) );
```

### ⚫ XSS — `includes/class-metasync-settings-registration.php:1638` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -1638 +1638 @@
+                // FIX: esc_html( $option_key )   /* or esc_attr / wp_kses_post depending on context */
                 printf( '<input type="text" id="alexa_site_verification" name="' . $option_key . '[searchengines][alexa_site_verification]" value="%s" size="50" />', esc_attr( $value ) );
```

### ⚫ XSS — `includes/class-metasync-settings-registration.php:1649` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-metasync-settings-registration.php
+++ b/includes/class-metasync-settings-registration.php
@@ -1649 +1649 @@
+                // FIX: esc_html( $option_key )   /* or esc_attr / wp_kses_post depending on context */
                 printf( '<input type="text" id="norton_save_site_verification" name="' . $option_key . '[searchengines][norton_save_site_verification]" value="%s" size="50" />', esc_attr( $value ) );
```

### ⚫ XSS — `media-optimization/views/image-library-tab.php:98` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/media-optimization/views/image-library-tab.php
+++ b/media-optimization/views/image-library-tab.php
@@ -98 +98 @@
+    // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <input type="hidden" name="page" value="<?php echo esc_attr($_REQUEST['page'] ?? ''); ?>" />
```

### ⚫ XSS — `views/metasync-404-monitor.php:847` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/metasync-404-monitor.php
+++ b/views/metasync-404-monitor.php
@@ -847 +847 @@
-					   value="<?php echo esc_attr(isset($_REQUEST['date_from']) ? $_REQUEST['date_from'] : ''); ?>" 
+					   // FIX: esc_html( $_REQUEST['date_from'] )   /* or esc_attr / wp_kses_post depending on context */
+					   value="<?php echo esc_attr(isset($_REQUEST['date_from']) ? $_REQUEST['date_from'] : ''); ?>"
```

### ⚫ XSS — `views/metasync-404-monitor.php:852` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/metasync-404-monitor.php
+++ b/views/metasync-404-monitor.php
@@ -852 +852 @@
-					   value="<?php echo esc_attr(isset($_REQUEST['date_to']) ? $_REQUEST['date_to'] : ''); ?>" 
+					   // FIX: esc_html( $_REQUEST['date_to'] )   /* or esc_attr / wp_kses_post depending on context */
+					   value="<?php echo esc_attr(isset($_REQUEST['date_to']) ? $_REQUEST['date_to'] : ''); ?>"
```

### ⚫ XSS — `views/metasync-404-monitor.php:857` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/metasync-404-monitor.php
+++ b/views/metasync-404-monitor.php
@@ -857 +857 @@
-					   value="<?php echo esc_attr(isset($_REQUEST['min_hits']) ? $_REQUEST['min_hits'] : ''); ?>" 
+					   // FIX: esc_html( $_REQUEST['min_hits'] )   /* or esc_attr / wp_kses_post depending on context */
+					   value="<?php echo esc_attr(isset($_REQUEST['min_hits']) ? $_REQUEST['min_hits'] : ''); ?>"
```

### ⚫ XSS — `views/metasync-404-monitor.php:867` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/metasync-404-monitor.php
+++ b/views/metasync-404-monitor.php
@@ -867 +867 @@
-						   value="<?php echo esc_attr(isset($_REQUEST['s']) ? $_REQUEST['s'] : ''); ?>" 
+						   // FIX: esc_html( $_REQUEST['s'] )   /* or esc_attr / wp_kses_post depending on context */
+						   value="<?php echo esc_attr(isset($_REQUEST['s']) ? $_REQUEST['s'] : ''); ?>"
```

### ⚫ XSS — `views/metasync-redirection.php:917` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/metasync-redirection.php
+++ b/views/metasync-redirection.php
@@ -917 +917 @@
+				// FIX: esc_html( $_REQUEST['s'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="search" id="post-search-input" name="s" value="<?php echo esc_attr(isset($_REQUEST['s']) ? $_REQUEST['s'] : ''); ?>" placeholder="Search redirections...">
```

---

```
======================================
Round Summary

Target:          metasync
Version:         2.6.18
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      36  FalsePositives(x-verified): 51
Root Cause:      $uploaded_json = file_get_contents($_FILES['google_index_service_account_file'][
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

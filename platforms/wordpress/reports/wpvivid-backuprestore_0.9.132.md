# Vulnerability Scan Report — `wpvivid-backuprestore` v0.9.132

- Generated: 2026-07-31 11:35:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5a5715a82f396a3b6616688f5d432a320453863ed99de3ec5372046e7bf4276e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 12 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 4 |
| ⚫ likely_false_positive | 25 |

> Knowledge base has 41 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 LFI — `includes/class-wpvivid-backup-uploader.php:319` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpvivid-backup-uploader.php
+++ b/includes/class-wpvivid-backup-uploader.php
@@ -319 +319 @@
+// FIX: use an allowlist; validate_file($out) and restrict to a known base dir
 $out = @fopen("{$filePath}.part", $chunk == 0 ? "wb" : "ab");
```

### 🟡 SSRF — `includes/class-wpvivid-migrate.php:588` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpvivid-migrate.php
+++ b/includes/class-wpvivid-migrate.php
@@ -588 +588 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response=wp_remote_post($url,$args);
```

### 🟡 LFI — `includes/class-wpvivid.php:764` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpvivid.php
+++ b/includes/class-wpvivid.php
@@ -764 +764 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 $file = fopen($backup['log'], 'r');
```

### 🟡 LFI — `includes/class-wpvivid.php:830` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpvivid.php
+++ b/includes/class-wpvivid.php
@@ -830 +830 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 $file = fopen($log_file_name, 'r');
```

### 🟡 LFI — `includes/class-wpvivid.php:891` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpvivid.php
+++ b/includes/class-wpvivid.php
@@ -891 +891 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 $file = fopen($log_file_name, 'r');
```

### 🟡 LFI — `includes/class-wpvivid.php:3016` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpvivid.php
+++ b/includes/class-wpvivid.php
@@ -3016 +3016 @@
+// FIX: use an allowlist; validate_file($path) and restrict to a known base dir
 readfile($path);
```

### 🟡 LFI — `includes/class-wpvivid.php:7528` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpvivid.php
+++ b/includes/class-wpvivid.php
@@ -7528 +7528 @@
+// FIX: use an allowlist; validate_file($path) and restrict to a known base dir
 readfile($path);
```

### 🟡 LFI — `includes/class-wpvivid.php:7533` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpvivid.php
+++ b/includes/class-wpvivid.php
@@ -7533 +7533 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 $file = fopen($path, "r");
```

### 🟡 LFI — `includes/staging/class-wpvivid-staging-log-page.php:872` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/staging/class-wpvivid-staging-log-page.php
+++ b/includes/staging/class-wpvivid-staging-log-page.php
@@ -872 +872 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 $file = fopen($path, 'r');
```

### 🟡 LFI — `includes/staging/class-wpvivid-staging-log-page.php:1110` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/staging/class-wpvivid-staging-log-page.php
+++ b/includes/staging/class-wpvivid-staging-log-page.php
@@ -1110 +1110 @@
+// FIX: use an allowlist; validate_file($path) and restrict to a known base dir
 readfile($path);
```

### 🟡 LFI — `includes/staging/class-wpvivid-staging-log-page.php:1115` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/staging/class-wpvivid-staging-log-page.php
+++ b/includes/staging/class-wpvivid-staging-log-page.php
@@ -1115 +1115 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 $file = fopen($path, "r");
```

### 🟡 LFI — `includes/staging/class-wpvivid-staging.php:1729` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/staging/class-wpvivid-staging.php
+++ b/includes/staging/class-wpvivid-staging.php
@@ -1729 +1729 @@
+// FIX: use an allowlist; validate_file($mk_res) and restrict to a known base dir
 $mk_res = fopen($test_file_path, 'wb');
```

### 🟢 LFI — `includes/class-wpvivid-importer.php:2509` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $filename)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/class-wpvivid-importer.php
+++ b/includes/class-wpvivid-importer.php
@@ -2509 +2509 @@
+// FIX: use an allowlist; validate_file($filename) and restrict to a known base dir
 return fopen( $filename, $mode );
```

### 🔵 LFI — `includes/class-wpvivid-backup-uploader.php:336` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches fopen, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpvivid-backup-uploader.php
+++ b/includes/class-wpvivid-backup-uploader.php
@@ -336 +336 @@
+                // FIX: use an allowlist; validate_file($in) and restrict to a known base dir
                 $in = @fopen($status['file'], "rb");
```

### 🔵 FILE_DELETE — `includes/class-wpvivid-backup-uploader.php:352` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches wp_delete_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpvivid-backup-uploader.php
+++ b/includes/class-wpvivid-backup-uploader.php
@@ -352 +352 @@
+                // FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
                 @wp_delete_file($status['file']);
```

### 🔵 HEADER_INJECTION — `includes/customclass/class-wpvivid-one-drive.php:126` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches header, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/customclass/class-wpvivid-one-drive.php
+++ b/includes/customclass/class-wpvivid-one-drive.php
@@ -126 +126 @@
+                            // FIX: strip CR/LF and sanitize before header( $error )
                             header('Location: ' . admin_url() . 'admin.php?page=' . WPVIVID_PLUGIN_SLUG . '&action=wpvivid_one_drive&result=error&resp_msg=' . $error);
```

### 🔵 AUTH_BYPASS — `includes/staging/class-wpvivid-staging.php:1185` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_set_auth_cookie`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_set_auth_cookie, but the code path is guarded (auth, capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/staging/class-wpvivid-staging.php
+++ b/includes/staging/class-wpvivid-staging.php
@@ -1185 +1185 @@
+                    // FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
                     wp_set_auth_cookie( $user_data->ID, $rememberme );
```

## Cross-verified false positives

### ⚫ PRIVILEGE_ESCALATION — `includes/class-wpvivid-importer.php:751` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_insert_user_role`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches wp_insert_user_role with no sanitizer/guard on the path. Dataflow: PRIVILEGE_ESCALATION candidate via dataflow [multi-hop]: taint reaches wp_insert_user_role

**Suggested fix (diff):**

```diff
--- a/includes/class-wpvivid-importer.php
+++ b/includes/class-wpvivid-importer.php
@@ -751 +751 @@
+                    // FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
                     $user_id = wp_insert_user( $user_data );
```

### ⚫ XSS — `includes/class-wpvivid-importer.php:762` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-wpvivid-importer.php
+++ b/includes/class-wpvivid-importer.php
@@ -762 +762 @@
+                        // FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
                         echo ' ' . $user_id->get_error_message();
```

### ⚫ SQLI — `includes/class-wpvivid-export-import.php:679` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpvivid-export-import.php
+++ b/includes/class-wpvivid-export-import.php
@@ -679 +679 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $authors )   /* never interpolate raw */
 $authors = $wpdb->get_col( "SELECT DISTINCT post_author FROM {$wpdb->posts} WHERE post_type = '$post_type'" );
```

### ⚫ XSS — `includes/class-wpvivid-migrate.php:662` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpvivid-migrate.php
+++ b/includes/class-wpvivid-migrate.php
@@ -662 +662 @@
+// FIX: esc_html( $ret )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($ret);
```

### ⚫ XSS — `includes/class-wpvivid.php:7369` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpvivid.php
+++ b/includes/class-wpvivid.php
@@ -7369 +7369 @@
+// FIX: esc_html( $ret )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($ret);
```

### ⚫ XSS — `includes/customclass/class-wpvivid-send-to-site.php:958` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/customclass/class-wpvivid-send-to-site.php
+++ b/includes/customclass/class-wpvivid-send-to-site.php
@@ -958 +958 @@
+// FIX: esc_html( $ret )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($ret);
```

### ⚫ SQLI — `includes/staging/class-wpvivid-staging.php:1433` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/staging/class-wpvivid-staging.php
+++ b/includes/staging/class-wpvivid-staging.php
@@ -1433 +1433 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $db->get_results($sql, OBJECT_K);
```

### ⚫ SQLI — `includes/staging/class-wpvivid-staging.php:1438` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/staging/class-wpvivid-staging.php
+++ b/includes/staging/class-wpvivid-staging.php
@@ -1438 +1438 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $db )   /* never interpolate raw */
 $db->query("DROP TABLE IF EXISTS {$table_name}");
```

### ⚫ SQLI — `includes/staging/class-wpvivid-staging.php:1641` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/staging/class-wpvivid-staging.php
+++ b/includes/staging/class-wpvivid-staging.php
@@ -1641 +1641 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $db->get_results($sql, OBJECT_K);
```

### ⚫ XSS — `includes/upload-cleaner/class-wpvivid-uploads-cleaner.php:3169` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/upload-cleaner/class-wpvivid-uploads-cleaner.php
+++ b/includes/upload-cleaner/class-wpvivid-uploads-cleaner.php
@@ -3169 +3169 @@
+// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($result);
```

### ⚫ XSS — `includes/upload-cleaner/class-wpvivid-uploads-cleaner.php:3254` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/upload-cleaner/class-wpvivid-uploads-cleaner.php
+++ b/includes/upload-cleaner/class-wpvivid-uploads-cleaner.php
@@ -3254 +3254 @@
+// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($result);
```

### ⚫ FILE_UPLOAD — `includes/class-wpvivid-backup-uploader.php:332` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpvivid-backup-uploader.php
+++ b/includes/class-wpvivid-backup-uploader.php
@@ -332 +332 @@
+                // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                 $status = wp_handle_upload($_FILES['async-upload'],$options);
```

### ⚫ FILE_UPLOAD — `includes/class-wpvivid-export-import.php:2255` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpvivid-export-import.php
+++ b/includes/class-wpvivid-export-import.php
@@ -2255 +2255 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $status = wp_handle_upload($_FILES['async-upload'],$options);
```

### ⚫ PATH_TRAVERSAL — `includes/class-wpvivid-export-import.php:2269` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches rename, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpvivid-export-import.php
+++ b/includes/class-wpvivid-export-import.php
@@ -2269 +2269 @@
+            // FIX: sanitize_file_name( basename( $status['file'] ) ) + base-dir containment check
             rename($status['file'],$path.$file_name.'_'.$chunk.'.tmp');
```

### ⚫ OPEN_REDIRECT — `includes/customclass/class-wpvivid-google-drive.php:139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches header_location, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/customclass/class-wpvivid-google-drive.php
+++ b/includes/customclass/class-wpvivid-google-drive.php
@@ -139 +139 @@
+                            // FIX: wp_safe_redirect( wp_validate_redirect( $_GET['error'], home_url() ) )
                             header('Location: '.admin_url().'admin.php?page='.WPVIVID_PLUGIN_SLUG.'&action=wpvivid_google_drive&main_tab=storage&sub_tab=googledrive&sub_page=storage_account_google_drive&result=error&resp_msg='.sanitize_text_field($_GET['error']));
```

### ⚫ OPEN_REDIRECT — `includes/customclass/class-wpvivid-one-drive.php:126` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches header_location, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/customclass/class-wpvivid-one-drive.php
+++ b/includes/customclass/class-wpvivid-one-drive.php
@@ -126 +126 @@
+                            // FIX: wp_safe_redirect( wp_validate_redirect( $error, home_url() ) )
                             header('Location: ' . admin_url() . 'admin.php?page=' . WPVIVID_PLUGIN_SLUG . '&action=wpvivid_one_drive&result=error&resp_msg=' . $error);
```

### ⚫ XSS — `admin/partials/wpvivid-admin-display.php:273` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/wpvivid-admin-display.php
+++ b/admin/partials/wpvivid-admin-display.php
@@ -273 +273 @@
+                            // FIX: esc_html( $sub_tab )   /* or esc_attr / wp_kses_post depending on context */
                             switchstorageTabs('<?php echo esc_attr($sub_tab); ?>','<?php echo esc_attr($sub_page) ?>');
```

### ⚫ XSS — `includes/class-wpvivid-backup-uploader.php:345` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpvivid-backup-uploader.php
+++ b/includes/class-wpvivid-backup-uploader.php
@@ -345 +345 @@
+                    // FIX: esc_html( $status['file'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo wp_json_encode(array('result'=>'failed','error'=>"Failed to open tmp file.path:".$status['file']));
```

### ⚫ XSS — `includes/class-wpvivid-export-import.php:2260` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpvivid-export-import.php
+++ b/includes/class-wpvivid-export-import.php
@@ -2260 +2260 @@
+            // FIX: esc_html( $status['error'] )   /* or esc_attr / wp_kses_post depending on context */
             echo wp_json_encode(array('result'=>WPVIVID_FAILED, 'error' => $status['error']));
```

### ⚫ XSS — `includes/customclass/class-wpvivid-dropbox.php:483` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/customclass/class-wpvivid-dropbox.php
+++ b/includes/customclass/class-wpvivid-dropbox.php
@@ -483 +483 @@
+        // FIX: esc_html( $_GET['resp_msg'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<div class="notice notice-error"><p>'.esc_html($_GET['resp_msg']).'</p></div>';
```

### ⚫ HEADER_INJECTION — `includes/customclass/class-wpvivid-google-drive.php:139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/customclass/class-wpvivid-google-drive.php
+++ b/includes/customclass/class-wpvivid-google-drive.php
@@ -139 +139 @@
+                            // FIX: strip CR/LF and sanitize before header( $_GET['error'] )
                             header('Location: '.admin_url().'admin.php?page='.WPVIVID_PLUGIN_SLUG.'&action=wpvivid_google_drive&main_tab=storage&sub_tab=googledrive&sub_page=storage_account_google_drive&result=error&resp_msg='.sanitize_text_field($_GET['error']));
```

### ⚫ XSS — `includes/customclass/class-wpvivid-google-drive.php:210` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/customclass/class-wpvivid-google-drive.php
+++ b/includes/customclass/class-wpvivid-google-drive.php
@@ -210 +210 @@
+        // FIX: esc_html( $_GET['resp_msg'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<div class="notice notice-error"><p>'.esc_html($_GET['resp_msg']).'</p></div>';
```

### ⚫ XSS — `includes/customclass/class-wpvivid-one-drive.php:193` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/customclass/class-wpvivid-one-drive.php
+++ b/includes/customclass/class-wpvivid-one-drive.php
@@ -193 +193 @@
+        // FIX: esc_html( $_GET['resp_msg'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<div class="notice notice-error"><p>'.esc_html($_GET['resp_msg']).'</p></div>';
```

### ⚫ XSS — `includes/upload-cleaner/class-wpvivid-uploads-cleaner.php:1125` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/upload-cleaner/class-wpvivid-uploads-cleaner.php
+++ b/includes/upload-cleaner/class-wpvivid-uploads-cleaner.php
@@ -1125 +1125 @@
+                            // FIX: esc_html( $folder )   /* or esc_attr / wp_kses_post depending on context */
                             echo "<option value='".esc_attr($folder)."'>".esc_html($folder)."</option>";
```

### ⚫ XSS — `includes/upload-cleaner/class-wpvivid-uploads-cleaner.php:1766` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/upload-cleaner/class-wpvivid-uploads-cleaner.php
+++ b/includes/upload-cleaner/class-wpvivid-uploads-cleaner.php
@@ -1766 +1766 @@
+                        // FIX: esc_html( $folder )   /* or esc_attr / wp_kses_post depending on context */
                         echo "<option value='".esc_attr($folder)."'>".esc_html($folder)."</option>";
```

---

```
======================================
Round Summary

Target:          wpvivid-backuprestore
Version:         0.9.132
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      17  FalsePositives(x-verified): 25
Root Cause:      $out = @fopen("{$filePath}.part", $chunk == 0 ? "wb" : "ab");
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

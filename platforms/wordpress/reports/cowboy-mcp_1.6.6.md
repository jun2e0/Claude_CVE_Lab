# Vulnerability Scan Report — `cowboy-mcp` v1.6.6

- Generated: 2026-09-17 12:03:04Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0ffcb00fbf7dac0ba3795996975d0738ae8ec6d5bde4cb23b2db897a1271d902`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 10 |
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 FILE_DELETE — `includes/class-mcp-installer.php:257` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `rmdir`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $dir)]: taint reaches rmdir

**Suggested fix (diff):**

```diff
--- a/includes/class-mcp-installer.php
+++ b/includes/class-mcp-installer.php
@@ -257 +257 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @rmdir( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_system_operations_rmdir
```

### 🟢 FILE_DELETE — `includes/class-mcp-installer.php:726` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $type)]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/includes/class-mcp-installer.php
+++ b/includes/class-mcp-installer.php
@@ -726 +726 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file( $backup );
```

### 🟢 FILE_DELETE — `includes/class-mcp-installer.php:733` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $type)]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/includes/class-mcp-installer.php
+++ b/includes/class-mcp-installer.php
@@ -733 +733 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file( $path );
```

### 🟢 FILE_DELETE — `includes/class-mcp-installer.php:746` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $type)]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/includes/class-mcp-installer.php
+++ b/includes/class-mcp-installer.php
@@ -746 +746 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file( $backup );
```

### 🟢 HEADER_INJECTION — `includes/class-mcp-oauth.php:429` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $data)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/class-mcp-oauth.php
+++ b/includes/class-mcp-oauth.php
@@ -429 +429 @@
+// FIX: strip CR/LF and sanitize before header( $resp )
 $resp->header( 'Access-Control-Allow-Origin', '*' );
```

### 🟢 LFI — `includes/class-mcp-rollback.php:526` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $id/$type)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-mcp-rollback.php
+++ b/includes/class-mcp-rollback.php
@@ -526 +526 @@
+// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 $content = file_get_contents( $full ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### 🟢 FILE_DELETE — `includes/class-mcp-rollback.php:823` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $type)]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/includes/class-mcp-rollback.php
+++ b/includes/class-mcp-rollback.php
@@ -823 +823 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file( $current );
```

### 🟢 PATH_TRAVERSAL — `includes/class-mcp-rollback.php:858` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $type)]: taint reaches rename

**Suggested fix (diff):**

```diff
--- a/includes/class-mcp-rollback.php
+++ b/includes/class-mcp-rollback.php
@@ -858 +858 @@
+// FIX: sanitize_file_name( basename( $had_current ) ) + base-dir containment check
 if ( $had_current && ! @rename( $current, $aside ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.rename_rename -- atomic swap; WP_Filesystem requires wp-admin includes (hard invariant)
```

### 🟢 PATH_TRAVERSAL — `includes/class-mcp-rollback.php:862` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $type)]: taint reaches rename

**Suggested fix (diff):**

```diff
--- a/includes/class-mcp-rollback.php
+++ b/includes/class-mcp-rollback.php
@@ -862 +862 @@
+// FIX: sanitize_file_name( basename( $staged ) ) + base-dir containment check
 if ( ! @rename( $staged, $current ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.rename_rename -- atomic swap; WP_Filesystem requires wp-admin includes (hard invariant)
```

### 🟢 FILE_DELETE — `includes/class-mcp-rollback.php:874` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $type)]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/includes/class-mcp-rollback.php
+++ b/includes/class-mcp-rollback.php
@@ -874 +874 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file( $aside );
```

### 🔵 OPTIONS_WRITE — `includes/class-mcp-oauth.php:303` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-mcp-oauth.php
+++ b/includes/class-mcp-oauth.php
@@ -303 +303 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( self::REFRESH_OPTION, $refresh, false );
```

### 🔵 OPTIONS_WRITE — `includes/class-mcp-oauth.php:314` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-mcp-oauth.php
+++ b/includes/class-mcp-oauth.php
@@ -314 +314 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( self::REFRESH_OPTION, $refresh, false );
```

### ⚪ OPTIONS_WRITE — `includes/class-mcp-oauth.php:137` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-mcp-oauth.php
+++ b/includes/class-mcp-oauth.php
@@ -137 +137 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( self::REFRESH_OPTION, $refresh, false );
```

### ⚪ OPTIONS_WRITE — `includes/class-mcp-oauth.php:189` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-mcp-oauth.php
+++ b/includes/class-mcp-oauth.php
@@ -189 +189 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( self::REFRESH_OPTION, $refresh, false );
```

### ⚪ OPTIONS_WRITE — `includes/class-mcp-oauth.php:291` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-mcp-oauth.php
+++ b/includes/class-mcp-oauth.php
@@ -291 +291 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( self::REFRESH_OPTION, $refresh, false );
```

### ⚪ OPTIONS_WRITE — `includes/class-mcp-oauth.php:391` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-mcp-oauth.php
+++ b/includes/class-mcp-oauth.php
@@ -391 +391 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( self::REFRESH_OPTION, $refresh, false );
```

### 🔶 SQL_INJECTION — `includes/class-mcp-checkpoint.php:268` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $actual reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/class-mcp-tools.php:292` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $params)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/class-mcp-tools.php
+++ b/includes/class-mcp-tools.php
@@ -292 +292 @@
+// FIX: use an allowlist; validate_file($name) and restrict to a known base dir
 : "This credential's scope does not include {$name}.";
```

### ⚫ RCE — `includes/class-mcp-tools.php:359` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $params)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/class-mcp-tools.php
+++ b/includes/class-mcp-tools.php
@@ -359 +359 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 $result = call_user_func( $handler, $args );
```

---

```
======================================
Round Summary

Target:          cowboy-mcp
Version:         1.6.6
Finding:         file_delete via rmdir
Status:          likely_true_positive_dataflow
Candidates:      17  FalsePositives(x-verified): 2
Root Cause:      @rmdir( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordP
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

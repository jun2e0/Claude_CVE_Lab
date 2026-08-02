# Vulnerability Scan Report — `swift-performance-lite` v2.3.7.3

- Generated: 2026-08-02 04:40:58Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `b081cf92016a57b7298b89dd3d0c4c898c747f93b5c983a1738ddea73db608d2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 8 |
| 🟢 likely_true_positive_dataflow | 20 |
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 8 |
| ⚫ likely_false_positive | 44 |

## Findings (candidates / confirmed)

### 🟠 CONTENT_DELETE — `includes/classes/class.ajax.php:244` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches wpdb_delete with no sanitizer/guard on the path. Dataflow: CONTENT_DELETE candidate via dataflow [multi-hop]: taint reaches wpdb_delete

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.ajax.php
+++ b/includes/classes/class.ajax.php
@@ -244 +244 @@
+			// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 			$wpdb->delete($table_name, array('url' => $_REQUEST['url']));
```

### 🟠 OPTIONS_WRITE — `includes/classes/class.ajax.php:777` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.ajax.php
+++ b/includes/classes/class.ajax.php
@@ -777 +777 @@
+                  // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                   Swift_Performance::update_option('purchase-key', $license_key);
```

### 🟠 HEADER_INJECTION — `modules/asset-manager/asset-manager.php:1997` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/modules/asset-manager/asset-manager.php
+++ b/modules/asset-manager/asset-manager.php
@@ -1997 +1997 @@
+                        // FIX: strip CR/LF and sanitize before header( $asset_path )
                         header('Content-Type: ' . (preg_match('~\.js$~', parse_url($asset_path, PHP_URL_PATH)) ? 'text/javascript' : 'text/css'));
```

### 🟠 LFI — `modules/asset-manager/asset-manager.php:2001` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file

**Suggested fix (diff):**

```diff
--- a/modules/asset-manager/asset-manager.php
+++ b/modules/asset-manager/asset-manager.php
@@ -2001 +2001 @@
+                        // FIX: use an allowlist; validate_file($asset_path) and restrict to a known base dir
                         Swift_Performance::log('Loading remote file (http://' . $asset_path . ') failed. Error: ' . $response->get_error_message(), 1);
```

### 🟠 SQLI — `modules/cache/cache.php:1083` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `mysqli_query`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches mysqli_query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches mysqli_query

**Suggested fix (diff):**

```diff
--- a/modules/cache/cache.php
+++ b/modules/cache/cache.php
@@ -1083 +1083 @@
+                        // FIX: $wpdb->prepare( "... WHERE col = %s", $id )   /* never interpolate raw */
                         Swift_Performance::mysql_query("UPDATE " . SWIFT_PERFORMANCE_TABLE_PREFIX . "warmup SET timestamp = 0, type = '' WHERE id = '{$id}' LIMIT 1");
```

### 🟠 SSRF — `modules/cache/cache.php:2499` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/modules/cache/cache.php
+++ b/modules/cache/cache.php
@@ -2499 +2499 @@
+            // FIX: wp_http_validate_url( $response ) + host allowlist before the request
             $response = wp_remote_post(home_url($_SERVER['REQUEST_URI']), array(
```

### 🟠 HEADER_INJECTION — `modules/google-analytics/google-analytics.php:42` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/modules/google-analytics/google-analytics.php
+++ b/modules/google-analytics/google-analytics.php
@@ -42 +42 @@
+                              // FIX: strip CR/LF and sanitize before header( $cid )
                               setcookie('spcid', $cid, time() + (3600 * 24 * 180), "/");
```

### 🟠 OPTIONS_WRITE — `performance.php:2195` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $key/$value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/performance.php
+++ b/performance.php
@@ -2195 +2195 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		public static function update_option($key, $value){
```

### 🟢 OPTIONS_WRITE — `includes/classes/class.ajax.php:682` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.ajax.php
+++ b/includes/classes/class.ajax.php
@@ -682 +682 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('swift_performance_preview', $options);
```

### 🟢 OPTIONS_WRITE — `includes/setup/setup.php:179` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/setup/setup.php
+++ b/includes/setup/setup.php
@@ -179 +179 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 Swift_Performance::update_option('lazy-load-scripts', $response['to_lazyload']);
```

### 🟢 SSRF — `includes/setup/setup.php:280` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/setup/setup.php
+++ b/includes/setup/setup.php
@@ -280 +280 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get(home_url(), array('timeout' => 60, 'sslverify' => false));
```

### 🟢 SSRF — `includes/setup/setup.php:312` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/setup/setup.php
+++ b/includes/setup/setup.php
@@ -312 +312 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get(home_url(), array('timeout' => 60, 'sslverify' => false));
```

### 🟢 XSS — `modules/asset-manager/asset-manager.php:1998` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/asset-manager/asset-manager.php
+++ b/modules/asset-manager/asset-manager.php
@@ -1998 +1998 @@
+// FIX: esc_html( $response['body'] )   /* or esc_attr / wp_kses_post depending on context */
 echo $response['body'];
```

### 🟢 SSRF — `modules/cache/cache.php:1097` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/modules/cache/cache.php
+++ b/modules/cache/cache.php
@@ -1097 +1097 @@
+// FIX: wp_http_validate_url( $bb_permalink ) + host allowlist before the request
 wp_remote_get($bb_permalink);
```

### 🟢 SQLI — `modules/cache/cache.php:1498` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $permalink)]: taint reaches wpdb->get_col

**Suggested fix (diff):**

```diff
--- a/modules/cache/cache.php
+++ b/modules/cache/cache.php
@@ -1498 +1498 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $transients )   /* never interpolate raw */
 $transients = $wpdb->get_col("SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE '_transient_swift_performance_dynamic_{$url_path}_%'");
```

### 🟢 PATH_TRAVERSAL — `modules/cache/cache.php:2129` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $content/$file)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/modules/cache/cache.php
+++ b/modules/cache/cache.php
@@ -2129 +2129 @@
+// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 @file_put_contents(SWIFT_PERFORMANCE_CACHE_DIR . $file, $content);
```

### 🟢 PATH_TRAVERSAL — `modules/cache/cache.php:2176` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `scandir`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $dir)]: taint reaches scandir

**Suggested fix (diff):**

```diff
--- a/modules/cache/cache.php
+++ b/modules/cache/cache.php
@@ -2176 +2176 @@
+// FIX: sanitize_file_name( basename( $dirlist ) ) + base-dir containment check
 $dirlist = scandir($cache_dir . $dir);
```

### 🟢 PATH_TRAVERSAL — `modules/cache/cache.php:2181` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $dir)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/modules/cache/cache.php
+++ b/modules/cache/cache.php
@@ -2181 +2181 @@
+// FIX: sanitize_file_name( basename( $cache_dir ) ) + base-dir containment check
 is_dir($cache_dir . $dir . '/'. $file) ? self::recursive_rmdir($dir . '/'. $file, $check_filetime) : @unlink($cache_dir . $dir . '/'. $file);
```

### 🟢 FILE_DELETE — `modules/cache/cache.php:2181` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $dir)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/modules/cache/cache.php
+++ b/modules/cache/cache.php
@@ -2181 +2181 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 is_dir($cache_dir . $dir . '/'. $file) ? self::recursive_rmdir($dir . '/'. $file, $check_filetime) : @unlink($cache_dir . $dir . '/'. $file);
```

### 🟢 FILE_DELETE — `modules/cache/cache.php:2185` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `rmdir`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $dir)]: taint reaches rmdir

**Suggested fix (diff):**

```diff
--- a/modules/cache/cache.php
+++ b/modules/cache/cache.php
@@ -2185 +2185 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @rmdir($cache_dir . $dir);
```

### 🟢 SSRF — `modules/cache/cache.php:2207` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/modules/cache/cache.php
+++ b/modules/cache/cache.php
@@ -2207 +2207 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request($purge_url, array( 'method' => apply_filters('swift_performance_purge_varnish_method','PURGE'), 'headers' => array( 'host' => parse_url(home_url(), PHP_URL_HOST), 'X-Purge-Method' => ($wildcard ? 'regex' : 'exact'))));
```

### 🟢 OPTIONS_WRITE — `modules/plugin-organizer/plugin-organizer.php:85` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/modules/plugin-organizer/plugin-organizer.php
+++ b/modules/plugin-organizer/plugin-organizer.php
@@ -85 +85 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('swift_performance_plugin_organizer', $swift_performance_plugin_organizer);
```

### 🟢 OPTIONS_WRITE — `performance.php:2061` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $expiration/$transient/$value)]: taint reaches add_option

**Suggested fix (diff):**

```diff
--- a/performance.php
+++ b/performance.php
@@ -2061 +2061 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 add_option( $transient_timeout, time() + $expiration, '', 'no' );
```

### 🟢 OPTIONS_WRITE — `performance.php:2070` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $expiration/$transient/$value)]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/performance.php
+++ b/performance.php
@@ -2070 +2070 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 delete_option( $transient_option );
```

### 🟢 OPTIONS_WRITE — `performance.php:2075` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $expiration/$transient/$value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/performance.php
+++ b/performance.php
@@ -2075 +2075 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $transient_timeout, time() + $expiration );
```

### 🟢 OPTIONS_WRITE — `performance.php:2079` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $expiration/$transient/$value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/performance.php
+++ b/performance.php
@@ -2079 +2079 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $result = update_option( $transient_option, $value );
```

### 🟢 OPTIONS_WRITE — `performance.php:2231` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/performance.php
+++ b/performance.php
@@ -2231 +2231 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('swift_performance_options', $options);
```

### 🟢 SQLI — `performance.php:2882` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $query)]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/performance.php
+++ b/performance.php
@@ -2882 +2882 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query($query);
```

### 🔵 OPTIONS_WRITE — `includes/luv-framework/classes/class.option-fields.php:308` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/luv-framework/classes/class.option-fields.php
+++ b/includes/luv-framework/classes/class.option-fields.php
@@ -308 +308 @@
+                        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                         update_option($key, $value, $autoload);
```

### 🔵 OPTIONS_WRITE — `includes/setup/setup.php:119` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/setup/setup.php
+++ b/includes/setup/setup.php
@@ -119 +119 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					Swift_Performance::update_option('purchase-key', $key);
```

### 🔵 OPTIONS_WRITE — `includes/setup/setup.php:135` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/setup/setup.php
+++ b/includes/setup/setup.php
@@ -135 +135 @@
+						// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 						Swift_Performance::update_option('cloudflare-token', $_POST['cloudflare-token']);
```

### ⚪ XSS — `includes/cache-status/table-nav.php:2` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/cache-status/table-nav.php
+++ b/includes/cache-status/table-nav.php
@@ -2 +2 @@
+      // FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
       <form class="swift-list-table-filter" action="<?php echo set_url_scheme( 'http://' . $_SERVER['HTTP_HOST'] . preg_replace('~\?(.*)~','',$_SERVER['REQUEST_URI'] ))?>">
```

### ⚪ XSS — `includes/luv-framework/classes/class.fields.php:376` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/luv-framework/classes/class.fields.php
+++ b/includes/luv-framework/classes/class.fields.php
@@ -376 +376 @@
+                              // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
                               echo '<option value="'.$key.'"' . ($key == $field['value'] ? ' selected' : '') . '>' . $value . '</option>';
```

### ⚪ SQLI — `modules/image-optimizer/image-optimizer.php:333` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/image-optimizer/image-optimizer.php
+++ b/modules/image-optimizer/image-optimizer.php
@@ -333 +333 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $images )   /* never interpolate raw */
 		$images = $wpdb->get_results("SELECT hash, file, type, quality, status, settings FROM " . SWIFT_PERFORMANCE_IMAGE_TABLE . " WHERE status IN (2,3) ", ARRAY_A);
```

### ⚪ SQLI — `modules/image-optimizer/image-optimizer.php:759` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/image-optimizer/image-optimizer.php
+++ b/modules/image-optimizer/image-optimizer.php
@@ -759 +759 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $images )   /* never interpolate raw */
 		$images = $wpdb->get_results("SELECT hash, file, type, quality, status, settings FROM " . SWIFT_PERFORMANCE_IMAGE_TABLE . " WHERE status IN (2,3) ", ARRAY_A);
```

### ⚪ XSS — `modules/image-optimizer/templates/table-nav.php:5` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/image-optimizer/templates/table-nav.php
+++ b/modules/image-optimizer/templates/table-nav.php
@@ -5 +5 @@
+      // FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
       <form class="swift-list-table-filter" action="<?php echo set_url_scheme( 'http://' . $_SERVER['HTTP_HOST'] . preg_replace('~\?(.*)~','',$_SERVER['REQUEST_URI'] ))?>">
```

### ⚪ XSS — `templates/dashboard.php:102` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/dashboard.php
+++ b/templates/dashboard.php
@@ -102 +102 @@
+// FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" id="swift-performance-warmup-table-url" value="<?php echo set_url_scheme( 'http://' . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI'] );?>">
```

### ⚪ XSS — `templates/header.php:19` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/header.php
+++ b/templates/header.php
@@ -19 +19 @@
+                  // FIX: esc_html( $_GET['subpage'] )   /* or esc_attr / wp_kses_post depending on context */
                   <li<?php echo((isset($_GET['subpage']) && $_GET['subpage'] == $element['slug']) || (!isset($_GET['subpage']) && $element['slug'] == 'dashboard') ? ' class="active"' : '');?>>
```

### ⚪ XSS — `templates/whitelabel/dashboard.php:119` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/whitelabel/dashboard.php
+++ b/templates/whitelabel/dashboard.php
@@ -119 +119 @@
+// FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" id="swift-performance-warmup-table-url" value="<?php echo set_url_scheme( 'http://' . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI'] );?>">
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/class.ajax.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:swift_performance_ajaxify`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ajaxify() dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `modules/asset-manager/asset-manager.php:1989` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/modules/asset-manager/asset-manager.php
+++ b/modules/asset-manager/asset-manager.php
@@ -1989 +1989 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($url);
```

### ⚫ SSRF — `performance.php:1075` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $permalink); second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/performance.php
+++ b/performance.php
@@ -1075 +1075 @@
+// FIX: wp_http_validate_url( $permalink ) + host allowlist before the request
 wp_remote_get($permalink, array('headers' => apply_filters('swift_performance_prebuild_headers',array('X-merge-assets' => 'true', 'X-Prebuild' => md5(NONCE_SALT))), 'user-agent' => 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Safari/537.36', 'timeout' => 1, 'sslverify' => false));
```

### ⚫ SSRF — `performance.php:1079` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $permalink); second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/performance.php
+++ b/performance.php
@@ -1079 +1079 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($permalink, array('headers' => apply_filters('swift_performance_prebuild_headers',array('X-merge-assets' => 'true', 'X-Prebuild' => 'true')), 'user-agent' => 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Safari/537.36', 'timeout' => 120, 'sslverify' => false));
```

### ⚫ SSRF — `performance.php:1125` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $permalink); second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/performance.php
+++ b/performance.php
@@ -1125 +1125 @@
+// FIX: wp_http_validate_url( $permalink ) + host allowlist before the request
 wp_remote_get($permalink, array('headers' => apply_filters('swift_performance_mobile_prebuild_headers', array('X-merge-assets' => 'true', 'X-Prebuild' => md5(NONCE_SALT))), 'user-agent' => 'Mozilla/5.0 (iPhone; CPU iPhone OS 16_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.5 Mobile/15E148 Safari/604.1', 'timeout' => 1, 'sslverify' => false));
```

### ⚫ SSRF — `performance.php:1129` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $permalink); second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/performance.php
+++ b/performance.php
@@ -1129 +1129 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($permalink, array('headers' => apply_filters('swift_performance_mobile_prebuild_headers', array('X-merge-assets' => 'true', 'X-Prebuild' => 'true')), 'user-agent' => 'Mozilla/5.0 (iPhone; CPU iPhone OS 16_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.5 Mobile/15E148 Safari/604.1', 'timeout' => 120, 'sslverify' => false));
```

### ⚫ SSRF — `performance.php:2466` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $purchase_key); second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/performance.php
+++ b/performance.php
@@ -2466 +2466 @@
+// FIX: wp_http_validate_url( $validate ) + host allowlist before the request
 $validate = wp_remote_get(SWIFT_PERFORMANCE_API_URL . 'user/validate/?purchase-key=' . $purchase_key . '&site=' . Swift_Performance::home_url(), array('timeout' => 300));
```

### ⚫ OPEN_REDIRECT — `includes/promo/promo.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/promo/promo.php
+++ b/includes/promo/promo.php
@@ -59 +59 @@
+                              // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
                               wp_redirect(!empty($_SERVER['HTTP_REFERER']) ? $_SERVER['HTTP_REFERER'] : admin_url());die;
```

### ⚫ SQLI — `modules/image-optimizer/image-optimizer.php:187` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches wpdb->get_col, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/modules/image-optimizer/image-optimizer.php
+++ b/modules/image-optimizer/image-optimizer.php
@@ -187 +187 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $images )   /* never interpolate raw */
 					$images = $wpdb->get_col("SELECT hash FROM " . SWIFT_PERFORMANCE_IMAGE_TABLE);
```

### ⚫ SQLI — `modules/image-optimizer/image-optimizer.php:253` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches wpdb->get_results, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/modules/image-optimizer/image-optimizer.php
+++ b/modules/image-optimizer/image-optimizer.php
@@ -253 +253 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $images )   /* never interpolate raw */
 				$images = $wpdb->get_results("SELECT hash, file, type, width, height, original, quality, status FROM " . SWIFT_PERFORMANCE_IMAGE_TABLE, ARRAY_A);
```

### ⚫ OPEN_REDIRECT — `performance.php:354` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/performance.php
+++ b/performance.php
@@ -354 +354 @@
+						// FIX: wp_safe_redirect( wp_validate_redirect( $_GET['permalink'], home_url() ) )
 						wp_redirect($_GET['permalink']);
```

### ⚫ OPEN_REDIRECT — `performance.php:362` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/performance.php
+++ b/performance.php
@@ -362 +362 @@
+								// FIX: wp_safe_redirect( wp_validate_redirect( $_GET['permalink'], home_url() ) )
 								wp_redirect($_GET['permalink']);
```

### ⚫ XSS — `includes/cache-status/table-nav.php:5` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/cache-status/table-nav.php
+++ b/includes/cache-status/table-nav.php
@@ -5 +5 @@
+                  // FIX: esc_html( $_REQUEST['cache-status-filter'] )   /* or esc_attr / wp_kses_post depending on context */
                   <option value="cached"<?php echo (isset($_REQUEST['cache-status-filter']) ? ' ' . selected($_REQUEST['cache-status-filter'], 'cached', false) : '')?>><?php esc_html_e('Cached', 'swift-performance');?></option>
```

### ⚫ XSS — `includes/cache-status/table-nav.php:6` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/cache-status/table-nav.php
+++ b/includes/cache-status/table-nav.php
@@ -6 +6 @@
+                  // FIX: esc_html( $_REQUEST['cache-status-filter'] )   /* or esc_attr / wp_kses_post depending on context */
                   <option value="not-cached"<?php echo (isset($_REQUEST['cache-status-filter']) ? ' ' . selected($_REQUEST['cache-status-filter'], 'not-cached', false) : '')?>><?php esc_html_e('Not Cached', 'swift-performance');?></option>
```

### ⚫ XSS — `includes/cache-status/table-nav.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/cache-status/table-nav.php
+++ b/includes/cache-status/table-nav.php
@@ -7 +7 @@
+                  // FIX: esc_html( $_REQUEST['cache-status-filter'] )   /* or esc_attr / wp_kses_post depending on context */
                   <option value="not-cacheable"<?php echo (isset($_REQUEST['cache-status-filter']) ? ' ' . selected($_REQUEST['cache-status-filter'], 'not-cacheable', false) : '')?>><?php esc_html_e('Not Cacheable', 'swift-performance');?></option>
```

### ⚫ XSS — `includes/cache-status/table-nav.php:8` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/cache-status/table-nav.php
+++ b/includes/cache-status/table-nav.php
@@ -8 +8 @@
+                  // FIX: esc_html( $_REQUEST['cache-status-filter'] )   /* or esc_attr / wp_kses_post depending on context */
                   <option value="404"<?php echo (isset($_REQUEST['cache-status-filter']) ? ' ' . selected($_REQUEST['cache-status-filter'], '404', false) : '')?>><?php esc_html_e('Cached 404', 'swift-performance');?></option>
```

### ⚫ XSS — `includes/cache-status/table-nav.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/cache-status/table-nav.php
+++ b/includes/cache-status/table-nav.php
@@ -9 +9 @@
+                  // FIX: esc_html( $_REQUEST['cache-status-filter'] )   /* or esc_attr / wp_kses_post depending on context */
                   <option value="redirect"<?php echo (isset($_REQUEST['cache-status-filter']) ? ' ' . selected($_REQUEST['cache-status-filter'], 'redirect', false) : '')?>><?php esc_html_e('Redirect', 'swift-performance');?></option>
```

### ⚫ XSS — `includes/cache-status/table-nav.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/cache-status/table-nav.php
+++ b/includes/cache-status/table-nav.php
@@ -14 +14 @@
+            // FIX: esc_html( $_REQUEST['s'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="search" id="swift-list-table-search-input" class="swift-input" placeholder="<?php esc_html_e('Start typing...', 'swift-performance')?>" name="s" value="<?php echo (isset($_REQUEST['s']) ? esc_attr($_REQUEST['s']) : '');?>">
```

### ⚫ SQLI — `includes/classes/class.ajax.php:297` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.ajax.php
+++ b/includes/classes/class.ajax.php
@@ -297 +297 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query($wpdb->prepare("INSERT IGNORE INTO {$table_name} (id, url, priority, menu_item) VALUES (%s, %s, %d, 0)", Swift_Performance::get_warmup_id($url), $url, $priority ));
```

### ⚫ SQLI — `modules/cache/cache.php:2564` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `mysqli_query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/cache/cache.php
+++ b/modules/cache/cache.php
@@ -2564 +2564 @@
+                  // FIX: $wpdb->prepare( "... WHERE col = %s", $update_priority )   /* never interpolate raw */
                   return Swift_Performance::mysql_query("UPDATE " . SWIFT_PERFORMANCE_TABLE_PREFIX . "warmup SET {$update_priority}timestamp = '".esc_sql($timestamp)."', type = '".esc_sql($type)."' WHERE id = '".esc_sql($id)."'");
```

### ⚫ SQLI — `modules/cache/cache.php:2567` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `mysqli_query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/cache/cache.php
+++ b/modules/cache/cache.php
@@ -2567 +2567 @@
+                  // FIX: $wpdb->prepare( "... WHERE col = %s", $id )   /* never interpolate raw */
                   return Swift_Performance::mysql_query("INSERT IGNORE INTO " . SWIFT_PERFORMANCE_TABLE_PREFIX . "warmup (id, url, timestamp, type, priority) VALUES ('".esc_sql($id)."', '".esc_url($permalink)."', '".esc_sql($timestamp)."', '".esc_sql($type)."', ".(int)$priority.") ON DUPLICATE KEY UPDATE timestamp = '".esc_sql($timestamp)."', type = '".esc_sql($type)."'");
```

### ⚫ SQLI — `modules/cache/cache.php:2584` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `mysqli_query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/cache/cache.php
+++ b/modules/cache/cache.php
@@ -2584 +2584 @@
+                  // FIX: $wpdb->prepare( "... WHERE col = %s", $id )   /* never interpolate raw */
                   Swift_Performance::mysql_query("DELETE FROM " . SWIFT_PERFORMANCE_TABLE_PREFIX . "warmup WHERE id = '".esc_sql($id)."'");
```

### ⚫ SQLI — `modules/image-optimizer/image-optimizer.php:142` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/image-optimizer/image-optimizer.php
+++ b/modules/image-optimizer/image-optimizer.php
@@ -142 +142 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $image )   /* never interpolate raw */
 				$image 		= $wpdb->get_row($wpdb->prepare("SELECT * FROM " . SWIFT_PERFORMANCE_IMAGE_TABLE . " WHERE hash = %s", $_REQUEST['hash']), ARRAY_A);
```

### ⚫ SQLI — `modules/image-optimizer/image-optimizer.php:216` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/image-optimizer/image-optimizer.php
+++ b/modules/image-optimizer/image-optimizer.php
@@ -216 +216 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query($wpdb->prepare("UPDATE " . SWIFT_PERFORMANCE_IMAGE_TABLE . " SET status = -1 WHERE hash = %s LIMIT 1", $hash));
```

### ⚫ SQLI — `modules/image-optimizer/image-optimizer.php:231` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/image-optimizer/image-optimizer.php
+++ b/modules/image-optimizer/image-optimizer.php
@@ -231 +231 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query($wpdb->prepare("UPDATE " . SWIFT_PERFORMANCE_IMAGE_TABLE . " SET status = 0 WHERE hash = %s LIMIT 1", $hash));
```

### ⚫ SQLI — `modules/image-optimizer/image-optimizer.php:362` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/image-optimizer/image-optimizer.php
+++ b/modules/image-optimizer/image-optimizer.php
@@ -362 +362 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query($wpdb->prepare("UPDATE " . SWIFT_PERFORMANCE_IMAGE_TABLE . " SET status = 0 WHERE hash = %s LIMIT 1", $hash));
```

### ⚫ SQLI — `modules/image-optimizer/image-optimizer.php:375` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/image-optimizer/image-optimizer.php
+++ b/modules/image-optimizer/image-optimizer.php
@@ -375 +375 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query($wpdb->prepare("UPDATE " . SWIFT_PERFORMANCE_IMAGE_TABLE . " SET status = 0 WHERE hash = %s LIMIT 1", $hash));
```

### ⚫ SQLI — `modules/image-optimizer/image-optimizer.php:388` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/image-optimizer/image-optimizer.php
+++ b/modules/image-optimizer/image-optimizer.php
@@ -388 +388 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query($wpdb->prepare("UPDATE " . SWIFT_PERFORMANCE_IMAGE_TABLE . " SET status = 1 WHERE hash = %s LIMIT 1", $hash));
```

### ⚫ SQLI — `modules/image-optimizer/image-optimizer.php:394` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/image-optimizer/image-optimizer.php
+++ b/modules/image-optimizer/image-optimizer.php
@@ -394 +394 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query($wpdb->prepare("UPDATE " . SWIFT_PERFORMANCE_IMAGE_TABLE . " SET status = 1 WHERE hash = %s LIMIT 1", $hash));
```

### ⚫ SQLI — `modules/image-optimizer/image-optimizer.php:400` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/image-optimizer/image-optimizer.php
+++ b/modules/image-optimizer/image-optimizer.php
@@ -400 +400 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query($wpdb->prepare("UPDATE " . SWIFT_PERFORMANCE_IMAGE_TABLE . " SET status = 0 WHERE hash = %s LIMIT 1", $hash));
```

### ⚫ SQLI — `modules/image-optimizer/image-optimizer.php:437` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/image-optimizer/image-optimizer.php
+++ b/modules/image-optimizer/image-optimizer.php
@@ -437 +437 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query($wpdb->prepare("UPDATE " . SWIFT_PERFORMANCE_IMAGE_TABLE . " SET status = 3 WHERE hash = %s LIMIT 1", $hash));
```

### ⚫ SQLI — `modules/image-optimizer/image-optimizer.php:446` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/image-optimizer/image-optimizer.php
+++ b/modules/image-optimizer/image-optimizer.php
@@ -446 +446 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query($wpdb->prepare("UPDATE " . SWIFT_PERFORMANCE_IMAGE_TABLE . " SET status = 2 WHERE hash = %s LIMIT 1", $hash));
```

### ⚫ SQLI — `modules/image-optimizer/image-optimizer.php:452` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/image-optimizer/image-optimizer.php
+++ b/modules/image-optimizer/image-optimizer.php
@@ -452 +452 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query($wpdb->prepare("UPDATE " . SWIFT_PERFORMANCE_IMAGE_TABLE . " SET quality = %d, status = 1, webp = %d WHERE hash = %s LIMIT 1", $response['quality'], $is_webp, $hash));
```

### ⚫ SQLI — `modules/image-optimizer/image-optimizer.php:456` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/image-optimizer/image-optimizer.php
+++ b/modules/image-optimizer/image-optimizer.php
@@ -456 +456 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query($wpdb->prepare("UPDATE " . SWIFT_PERFORMANCE_IMAGE_TABLE . " SET status = 1, webp = 1 WHERE hash = %s LIMIT 1", $hash));
```

### ⚫ SQLI — `modules/image-optimizer/image-optimizer.php:582` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/image-optimizer/image-optimizer.php
+++ b/modules/image-optimizer/image-optimizer.php
@@ -582 +582 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $file )   /* never interpolate raw */
 		$file = $wpdb->get_var($wpdb->prepare("SELECT file FROM " . SWIFT_PERFORMANCE_IMAGE_TABLE . " WHERE hash = %s", $hash));
```

### ⚫ SQLI — `modules/image-optimizer/image-optimizer.php:592` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/image-optimizer/image-optimizer.php
+++ b/modules/image-optimizer/image-optimizer.php
@@ -592 +592 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query($wpdb->prepare("UPDATE " . SWIFT_PERFORMANCE_IMAGE_TABLE . " SET quality = '', status = 0, webp = 0 WHERE hash = %s LIMIT 1", $hash));
```

### ⚫ SQLI — `modules/image-optimizer/image-optimizer.php:601` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/image-optimizer/image-optimizer.php
+++ b/modules/image-optimizer/image-optimizer.php
@@ -601 +601 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $file )   /* never interpolate raw */
 		$file = $wpdb->get_var($wpdb->prepare("SELECT file FROM " . SWIFT_PERFORMANCE_IMAGE_TABLE . " WHERE hash = %s", $hash));
```

### ⚫ SQLI — `modules/image-optimizer/image-optimizer.php:738` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/image-optimizer/image-optimizer.php
+++ b/modules/image-optimizer/image-optimizer.php
@@ -738 +738 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query($wpdb->prepare("UPDATE " . SWIFT_PERFORMANCE_IMAGE_TABLE . " SET width = %d, height = %d WHERE hash = %s", $width, $height, $hash));
```

### ⚫ XSS — `modules/image-optimizer/templates/table-nav.php:8` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/image-optimizer/templates/table-nav.php
+++ b/modules/image-optimizer/templates/table-nav.php
@@ -8 +8 @@
+                  // FIX: esc_html( $_REQUEST['status-filter'] )   /* or esc_attr / wp_kses_post depending on context */
                   <option value="1"<?php echo (isset($_REQUEST['status-filter']) ? ' ' . selected($_REQUEST['status-filter'], '1', false) : '')?>><?php esc_html_e('Optimized', 'swift-performance');?></option>
```

### ⚫ XSS — `modules/image-optimizer/templates/table-nav.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/image-optimizer/templates/table-nav.php
+++ b/modules/image-optimizer/templates/table-nav.php
@@ -9 +9 @@
+                  // FIX: esc_html( $_REQUEST['status-filter'] )   /* or esc_attr / wp_kses_post depending on context */
                   <option value="0"<?php echo (isset($_REQUEST['status-filter']) ? ' ' . selected($_REQUEST['status-filter'], '0', false) : '')?>><?php esc_html_e('Not Optimized', 'swift-performance');?></option>
```

### ⚫ XSS — `modules/image-optimizer/templates/table-nav.php:10` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/image-optimizer/templates/table-nav.php
+++ b/modules/image-optimizer/templates/table-nav.php
@@ -10 +10 @@
+                  // FIX: esc_html( $_REQUEST['status-filter'] )   /* or esc_attr / wp_kses_post depending on context */
                   <option value="2"<?php echo (isset($_REQUEST['status-filter']) ? ' ' . selected($_REQUEST['status-filter'], '2', false) : '')?>><?php esc_html_e('Queued', 'swift-performance');?></option>
```

### ⚫ XSS — `modules/image-optimizer/templates/table-nav.php:11` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/image-optimizer/templates/table-nav.php
+++ b/modules/image-optimizer/templates/table-nav.php
@@ -11 +11 @@
+                  // FIX: esc_html( $_REQUEST['status-filter'] )   /* or esc_attr / wp_kses_post depending on context */
                   <option value="-1"<?php echo (isset($_REQUEST['status-filter']) ? ' ' . selected($_REQUEST['status-filter'], '-1', false) : '')?>><?php esc_html_e('Excluded', 'swift-performance');?></option>
```

### ⚫ XSS — `modules/image-optimizer/templates/table-nav.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/image-optimizer/templates/table-nav.php
+++ b/modules/image-optimizer/templates/table-nav.php
@@ -12 +12 @@
+                  // FIX: esc_html( $_REQUEST['status-filter'] )   /* or esc_attr / wp_kses_post depending on context */
                   <option value="-2"<?php echo (isset($_REQUEST['status-filter']) ? ' ' . selected($_REQUEST['status-filter'], '-2', false) : '')?>><?php esc_html_e('Error', 'swift-performance');?></option>
```

### ⚫ XSS — `modules/image-optimizer/templates/table-nav.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/image-optimizer/templates/table-nav.php
+++ b/modules/image-optimizer/templates/table-nav.php
@@ -17 +17 @@
+            // FIX: esc_html( $search )   /* or esc_attr / wp_kses_post depending on context */
             <input type="search" id="swift-list-table-search-input" class="swift-input" placeholder="<?php esc_html_e('Start typing...', 'swift-performance')?>" name="s" value="<?php echo esc_attr($search);?>">
```

### ⚫ XSS — `templates/whitelabel/header.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/whitelabel/header.php
+++ b/templates/whitelabel/header.php
@@ -12 +12 @@
+            // FIX: esc_html( $_GET['subpage'] )   /* or esc_attr / wp_kses_post depending on context */
             <li<?php echo((isset($_GET['subpage']) && $_GET['subpage'] == $element['slug']) || (!isset($_GET['subpage']) && $element['slug'] == 'dashboard') ? ' class="active"' : '');?>><a href="<?php echo esc_url(add_query_arg('subpage', $element['slug'], menu_page_url(SWIFT_PERFORMANCE_SLUG, false)));?>"><?php echo esc_html($element['name']);?></a></li>
```

---

```
======================================
Round Summary

Target:          swift-performance-lite
Version:         2.3.7.3
Finding:         content_delete via wpdb_delete
Status:          likely_true_positive
Candidates:      40  FalsePositives(x-verified): 44
Root Cause:      $wpdb->delete($table_name, array('url' => $_REQUEST['url']));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

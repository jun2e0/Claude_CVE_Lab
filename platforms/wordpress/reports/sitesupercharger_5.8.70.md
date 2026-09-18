# Vulnerability Scan Report — `sitesupercharger` v5.8.70

- Generated: 2026-09-18 07:50:46Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `67744d17e3a4a4106be49c355af3013f7cdb093beb20a6aff52b0eaeb100fd94`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 17 |
| 🧭 sweep_review | 6 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🔵 inconclusive_authgated | 12 |
| ⚪ needs_review | 7 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 CONTENT_DELETE — `classes/class.ssc_supercharger.php:3676` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches wpdb_delete with no sanitizer/guard on the path. Dataflow: CONTENT_DELETE candidate via dataflow [multi-hop]: taint reaches wpdb_delete

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_supercharger.php
+++ b/classes/class.ssc_supercharger.php
@@ -3676 +3676 @@
+            // FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
             $wpdb->delete( $wpdb->prefix."ssc_".$groupType, array( 'id' => $row->id ) );
```

### 🟠 SSRF — `classes/class.ssc_supercharger.php:23958` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_supercharger.php
+++ b/classes/class.ssc_supercharger.php
@@ -23958 +23958 @@
+                // FIX: wp_http_validate_url( $resp ) + host allowlist before the request
                 $resp = wp_remote_get( $uri, array( 'timeout' => 5 ) );
```

### 🟢 OPEN_REDIRECT — `classes/class.ssc_canonical_host.php:331` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_canonical_host.php
+++ b/classes/class.ssc_canonical_host.php
@@ -331 +331 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $target, home_url() ) )
 header( 'Location: ' . $target, true, 301 );
```

### 🟢 HEADER_INJECTION — `classes/class.ssc_canonical_host.php:331` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_canonical_host.php
+++ b/classes/class.ssc_canonical_host.php
@@ -331 +331 @@
+// FIX: strip CR/LF and sanitize before header( $target )
 header( 'Location: ' . $target, true, 301 );
```

### 🟢 OPTIONS_WRITE — `classes/class.ssc_spam_quarantine.php:550` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_spam_quarantine.php
+++ b/classes/class.ssc_spam_quarantine.php
@@ -550 +550 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( self::OPTION_ALLOWLIST, $lines, false );
```

### 🟢 PATH_TRAVERSAL — `classes/class.ssc_supercharger.php:15763` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $message)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_supercharger.php
+++ b/classes/class.ssc_supercharger.php
@@ -15763 +15763 @@
+// FIX: sanitize_file_name( basename( $myfile ) ) + base-dir containment check
 fwrite($myfile, date_i18n("M j, Y g:i:sa",current_time('timestamp')) . ": " . $message . "\n");
```

### 🔵 OPTIONS_WRITE — `classes/class.ssc_supercharger.php:10129` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_supercharger.php
+++ b/classes/class.ssc_supercharger.php
@@ -10129 +10129 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'ssc_guid', preg_replace('/[^\w-]/', '', sanitize_text_field($_POST['ssc_guid']) ) );
```

### 🔵 OPTIONS_WRITE — `classes/class.ssc_supercharger.php:10132` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_supercharger.php
+++ b/classes/class.ssc_supercharger.php
@@ -10132 +10132 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'ssc_auth_key', sanitize_text_field($_POST['ssc_auth_key']) );
```

### 🔵 OPTIONS_WRITE — `classes/class.ssc_supercharger.php:10134` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_supercharger.php
+++ b/classes/class.ssc_supercharger.php
@@ -10134 +10134 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'ssc_schema_output', isset( $_POST['ssc_schema_output'] ) ? 'enabled' : 'disabled' );
```

### 🔵 OPTIONS_WRITE — `classes/class.ssc_supercharger.php:10136` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_supercharger.php
+++ b/classes/class.ssc_supercharger.php
@@ -10136 +10136 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'ssc_schema_extend_everywhere', isset( $_POST['ssc_schema_extend_everywhere'] ) ? 'enabled' : 'disabled' );
```

### 🔵 OPTIONS_WRITE — `classes/class.ssc_supercharger.php:10153` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_supercharger.php
+++ b/classes/class.ssc_supercharger.php
@@ -10153 +10153 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'ssc_disable_comments', isset( $_POST['ssc_disable_comments'] ) ? 1 : 0 );
```

### 🔵 OPTIONS_WRITE — `classes/class.ssc_supercharger.php:10158` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_supercharger.php
+++ b/classes/class.ssc_supercharger.php
@@ -10158 +10158 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'ssc_tracking_fb_pixel_id', preg_replace( '/[^0-9]/', '', sanitize_text_field( wp_unslash( $_POST['ssc_tracking_fb_pixel_id'] ) ) ) );
```

### 🔵 OPTIONS_WRITE — `classes/class.ssc_supercharger.php:10161` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_supercharger.php
+++ b/classes/class.ssc_supercharger.php
@@ -10161 +10161 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'ssc_tracking_ga4_id', preg_replace( '/[^A-Za-z0-9\-]/', '', sanitize_text_field( wp_unslash( $_POST['ssc_tracking_ga4_id'] ) ) ) );
```

### 🔵 OPTIONS_WRITE — `classes/class.ssc_supercharger.php:10164` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_supercharger.php
+++ b/classes/class.ssc_supercharger.php
@@ -10164 +10164 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'ssc_tracking_gtm_id', preg_replace( '/[^A-Za-z0-9\-]/', '', sanitize_text_field( wp_unslash( $_POST['ssc_tracking_gtm_id'] ) ) ) );
```

### 🔵 OPTIONS_WRITE — `classes/class.ssc_supercharger.php:10168` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_supercharger.php
+++ b/classes/class.ssc_supercharger.php
@@ -10168 +10168 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'ssc_tracking_custom_head', wp_unslash( $_POST['ssc_tracking_custom_head'] ) );
```

### 🔵 OPTIONS_WRITE — `classes/class.ssc_supercharger.php:10171` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_supercharger.php
+++ b/classes/class.ssc_supercharger.php
@@ -10171 +10171 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'ssc_tracking_custom_footer', wp_unslash( $_POST['ssc_tracking_custom_footer'] ) );
```

### 🔵 OPTIONS_WRITE — `classes/class.ssc_supercharger.php:10174` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_supercharger.php
+++ b/classes/class.ssc_supercharger.php
@@ -10174 +10174 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'ssc_api_token', sanitize_text_field($_POST['ssc_api_token']) );
```

### 🔵 OPTIONS_WRITE — `classes/class.ssc_supercharger.php:28056` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_supercharger.php
+++ b/classes/class.ssc_supercharger.php
@@ -28056 +28056 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option( 'ssc_html_minify', $enabled ? 'enabled' : 'disabled' );
```

### ⚪ SSRF — `classes/class.ssc_supercharger.php:13540` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_supercharger.php
+++ b/classes/class.ssc_supercharger.php
@@ -13540 +13540 @@
+                // FIX: wp_http_validate_url( $resp ) + host allowlist before the request
                 $resp = wp_remote_get( $path, $img_args );
```

### ⚪ LFI — `classes/class.ssc_supercharger.php:13959` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_supercharger.php
+++ b/classes/class.ssc_supercharger.php
@@ -13959 +13959 @@
+        // FIX: use an allowlist; validate_file($fh) and restrict to a known base dir
         $fh = @fopen( $path, 'rb' );
```

### ⚪ LFI — `classes/class.ssc_supercharger.php:14181` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_supercharger.php
+++ b/classes/class.ssc_supercharger.php
@@ -14181 +14181 @@
+        // FIX: use an allowlist; validate_file($existing) and restrict to a known base dir
         $existing = @file_get_contents( $path );
```

### ⚪ PATH_TRAVERSAL — `classes/class.ssc_supercharger.php:14239` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_supercharger.php
+++ b/classes/class.ssc_supercharger.php
@@ -14239 +14239 @@
+                // FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
                 @file_put_contents( $path, $cleaned );
```

### ⚪ PATH_TRAVERSAL — `classes/class.ssc_supercharger.php:14254` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_supercharger.php
+++ b/classes/class.ssc_supercharger.php
@@ -14254 +14254 @@
+            // FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
             @file_put_contents( $path, $new );
```

### ⚪ XXE — `classes/class.ssc_supercharger.php:15517` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `simplexml_load`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_supercharger.php
+++ b/classes/class.ssc_supercharger.php
@@ -15517 +15517 @@
+        // FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
         $result = @simplexml_load_string( $body );
```

### ⚪ XSS — `classes/class.ssc_supercharger.php:21651` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_supercharger.php
+++ b/classes/class.ssc_supercharger.php
@@ -21651 +21651 @@
+        // FIX: esc_html( $body )   /* or esc_attr / wp_kses_post depending on context */
         echo $body;
```

### 🔶 SQL_INJECTION — `classes/class.ssc_supercharger.php:1644` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $post_id reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `classes/class.ssc_shortpixel_sync.php:1252` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $out reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `classes/class.ssc_shortpixel_sync.php:1256` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $out reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `classes/class.ssc_supercharger.php:10273` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $images_completed reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `classes/class.ssc_supercharger.php:10274` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $pages_completed reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `classes/class.ssc_supercharger.php:10275` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $posts_completed reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `classes/class.ssc_supercharger.php:11879` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $images_completed reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `classes/class.ssc_supercharger.php:11880` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $pages_completed reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `classes/class.ssc_supercharger.php:11881` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $posts_completed reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `classes/class.ssc_supercharger.php:21532` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ssc_tracking_custom_head)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `classes/class.ssc_supercharger.php:21562` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=ssc_tracking_custom_footer)

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `classes/class.ssc_supercharger.php:1` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in @file:classes\class.ssc_supercharger.php (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `classes/class.ssc_supercharger.php:2301` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler readConfig is [NO-GUARD | HIGH+SENSITIVE] with guard=wp_ajax_nopriv_readConfig,wp_ajax_readConfig and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `classes/class.ssc_supercharger.php:2772` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler processQueue is [NO-GUARD | HIGH+SENSITIVE] with guard=wp_ajax_nopriv_processQueue,wp_ajax_processQueue and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `classes/class.ssc_supercharger.php:3634` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler processGroup is [NO-GUARD | HIGH+SENSITIVE] with guard=wp_ajax_nopriv_processGroup,wp_ajax_processGroup and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `classes/class.ssc_supercharger.php:3714` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler processImages is [NO-GUARD | HIGH+SENSITIVE] with guard=wp_ajax_nopriv_processImages,wp_ajax_processImages and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `classes/class.ssc_supercharger.php:3765` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler processCompleted is [NO-GUARD | HIGH+SENSITIVE] with guard=wp_ajax_nopriv_processCompleted,wp_ajax_processCompleted and no capability check

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `classes\class.ssc_supercharger.php:2301` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_nopriv_readConfig -> readConfig`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. engine8 sweep: entry point wp_ajax_nopriv_readConfig reaches readConfig() with NO authorization guard, and that path touches asyncThread() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `classes\class.ssc_supercharger.php:2301` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_readConfig -> readConfig`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. engine8 sweep: entry point wp_ajax_readConfig reaches readConfig() with NO authorization guard, and that path touches asyncThread() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `classes\class.ssc_supercharger.php:2772` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_nopriv_processQueue -> processQueue`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. engine8 sweep: entry point wp_ajax_nopriv_processQueue reaches processQueue() with NO authorization guard, and that path touches asyncThread() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `classes\class.ssc_supercharger.php:2772` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_processQueue -> processQueue`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. engine8 sweep: entry point wp_ajax_processQueue reaches processQueue() with NO authorization guard, and that path touches asyncThread() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `classes\class.ssc_supercharger.php:3765` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_nopriv_processCompleted -> processCompleted`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. engine8 sweep: entry point wp_ajax_nopriv_processCompleted reaches processCompleted() with NO authorization guard, and that path touches asyncThread() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `classes\class.ssc_supercharger.php:3765` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_processCompleted -> processCompleted`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. engine8 sweep: entry point wp_ajax_processCompleted reaches processCompleted() with NO authorization guard, and that path touches asyncThread() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `classes/class.ssc_supercharger.php:3654` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_supercharger.php
+++ b/classes/class.ssc_supercharger.php
@@ -3654 +3654 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $remaining )   /* never interpolate raw */
         $remaining = $wpdb->get_var( $wpdb->prepare("SELECT COUNT(*) FROM ".$wpdb->prefix."ssc_".$groupType." WHERE processGroup = %d", $groupNumber) );
```

### ⚫ SQLI — `classes/class.ssc_supercharger.php:3658` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_supercharger.php
+++ b/classes/class.ssc_supercharger.php
@@ -3658 +3658 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
         while(null !== $row = $wpdb->get_row( $wpdb->prepare("SELECT * FROM ".$wpdb->prefix."ssc_".$groupType." WHERE processGroup = %d LIMIT 0,1", $groupNumber))){
```

### ⚫ SQLI — `classes/class.ssc_supercharger.php:3687` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class.ssc_supercharger.php
+++ b/classes/class.ssc_supercharger.php
@@ -3687 +3687 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $still_remaining )   /* never interpolate raw */
                 $still_remaining = $wpdb->get_var( $wpdb->prepare("SELECT COUNT(*) FROM ".$wpdb->prefix."ssc_".$groupType." WHERE processGroup = %d", $groupNumber) );
```

---

```
======================================
Round Summary

Target:          sitesupercharger
Version:         5.8.70
Finding:         content_delete via wpdb_delete
Status:          likely_true_positive
Candidates:      48  FalsePositives(x-verified): 3
Root Cause:      $wpdb->delete( $wpdb->prefix."ssc_".$groupType, array( 'id' => $row->id ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

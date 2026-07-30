# Vulnerability Scan Report — `webappick-product-feed-for-woocommerce` v6.6.44

- Generated: 2026-07-30 08:23:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4300228baf3f8ae18f1b2a61a342be09c07dc8997d57f265aaddcb12d67d3840`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 10 |
| 🟢 likely_true_positive_dataflow | 16 |
| 🔵 inconclusive_authgated | 4 |
| ⚫ likely_false_positive | 6 |

> Knowledge base has 17 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 DESERIALIZE — `includes/helper.php:1107` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/helper.php
+++ b/includes/helper.php
@@ -1107 +1107 @@
+			// FIX: json_decode($feed_options) OR unserialize($feed_options, ['allowed_classes' => false])
 			$feed_options = maybe_unserialize( get_option( 'wf_feed_' . $filename ) );
```

### 🟡 LFI — `V5/Common/DownloadFiles.php:56` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/V5/Common/DownloadFiles.php
+++ b/V5/Common/DownloadFiles.php
@@ -56 +56 @@
+// FIX: use an allowlist; validate_file($fileDownload) and restrict to a known base dir
 $fileDownload = new FileDownload( fopen( $log_file_path, 'rb' ) );
```

### 🟡 LFI — `V5/Common/DownloadFiles.php:86` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/V5/Common/DownloadFiles.php
+++ b/V5/Common/DownloadFiles.php
@@ -86 +86 @@
+// FIX: use an allowlist; validate_file($fileData) and restrict to a known base dir
 $fileData     = fopen( $config->get_feed_path(), 'rb' );
```

### 🟡 DESERIALIZE — `admin/class-woo-feed-admin.php:297` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-woo-feed-admin.php
+++ b/admin/class-woo-feed-admin.php
@@ -297 +297 @@
+// FIX: json_decode($feed_options) OR unserialize($feed_options, ['allowed_classes' => false])
 $feed_options = maybe_unserialize(
```

### 🟡 DESERIALIZE — `admin/partials/woo-feed-category-mapping.php:23` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/partials/woo-feed-category-mapping.php
+++ b/admin/partials/woo-feed-category-mapping.php
@@ -23 +23 @@
+// FIX: json_decode($value) OR unserialize($value, ['allowed_classes' => false])
 $value  = maybe_unserialize( $option );
```

### 🟡 XSS — `admin/partials/woo-feed-category-mapping.php:41` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/partials/woo-feed-category-mapping.php
+++ b/admin/partials/woo-feed-category-mapping.php
@@ -41 +41 @@
+// FIX: esc_html( $wooFeedDropDown )   /* or esc_attr / wp_kses_post depending on context */
 echo $wooFeedDropDown->merchantsDropdown( isset( $value['mappingprovider'] ) ? $value['mappingprovider'] : '' );
```

### 🟡 DESERIALIZE — `includes/helper.php:3205` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/helper.php
+++ b/includes/helper.php
@@ -3205 +3205 @@
+// FIX: json_decode($oldMapping) OR unserialize($oldMapping, ['allowed_classes' => false])
 $oldMapping    = maybe_unserialize( get_option( $mappingOption, array() ) );
```

### 🟡 DESERIALIZE — `woo-feed.php:292` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/woo-feed.php
+++ b/woo-feed.php
@@ -292 +292 @@
+// FIX: json_decode($getFeedConfig) OR unserialize($getFeedConfig, ['allowed_classes' => false])
 $getFeedConfig = maybe_unserialize( get_option( 'wf_feed_' . $feedName ) );
```

### 🟡 DESERIALIZE — `woo-feed.php:367` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/woo-feed.php
+++ b/woo-feed.php
@@ -367 +367 @@
+// FIX: json_decode($getFeedConfig) OR unserialize($getFeedConfig, ['allowed_classes' => false])
 $getFeedConfig = maybe_unserialize( get_option( 'wf_feed_' . $feedName ) );
```

### 🟡 DESERIALIZE — `woo-feed.php:457` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/woo-feed.php
+++ b/woo-feed.php
@@ -457 +457 @@
+// FIX: json_decode($feedOldInfo) OR unserialize($feedOldInfo, ['allowed_classes' => false])
 $feedOldInfo = maybe_unserialize( get_option( 'wf_feed_' . $feedName ) );
```

### 🟡 DESERIALIZE — `woo-feed.php:812` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/woo-feed.php
+++ b/woo-feed.php
@@ -812 +812 @@
+// FIX: json_decode($feedInfo) OR unserialize($feedInfo, ['allowed_classes' => false])
 $feedInfo           = maybe_unserialize( get_option( $feedName ) );
```

### 🟢 LFI — `V5/Helper/FeedHelper.php:995` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $feed_service/$file_name/$info/$string/$type)]: taint reaches file

**Suggested fix (diff):**

```diff
--- a/V5/Helper/FeedHelper.php
+++ b/V5/Helper/FeedHelper.php
@@ -995 +995 @@
+// FIX: use an allowlist; validate_file($message) and restrict to a known base dir
 $message = $status ? \sprintf( 'Batch chunk file (%s) saved.', $file_name ) :
```

### 🟢 LFI — `V5/Helper/FeedHelper.php:1026` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $feed_service/$file_name/$type)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/V5/Helper/FeedHelper.php
+++ b/V5/Helper/FeedHelper.php
@@ -1026 +1026 @@
+// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 $data = \file_get_contents( $file ); // Consider adding error handling here.
```

### 🟢 OPTIONS_WRITE — `V5/Output/WPOptions.php:109` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $option_lists)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/V5/Output/WPOptions.php
+++ b/V5/Output/WPOptions.php
@@ -109 +109 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( AttributeValueByType::WP_OPTION_NAME, $option_lists );
```

### 🟢 PATH_TRAVERSAL — `V5/Utility/FileSystem.php:66` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file/$path)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/V5/Utility/FileSystem.php
+++ b/V5/Utility/FileSystem.php
@@ -66 +66 @@
+// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 unlink( $file ); // phpcs:ignore
```

### 🟢 FILE_DELETE — `V5/Utility/FileSystem.php:66` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $file/$path)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/V5/Utility/FileSystem.php
+++ b/V5/Utility/FileSystem.php
@@ -66 +66 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 unlink( $file ); // phpcs:ignore
```

### 🟢 LFI — `V5/Utility/FileSystem.php:68` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file/$path)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/V5/Utility/FileSystem.php
+++ b/V5/Utility/FileSystem.php
@@ -68 +68 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen( $file, 'w' ); // phpcs:ignore
```

### 🟢 CONTENT_DELETE — `admin/class-woo-feed-category-list.php:170` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. CONTENT_DELETE candidate via dataflow [interprocedural (param $id)]: taint reaches wpdb_delete

**Suggested fix (diff):**

```diff
--- a/admin/class-woo-feed-category-list.php
+++ b/admin/class-woo-feed-category-list.php
@@ -170 +170 @@
+// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 return $wpdb->delete( "{$wpdb->prefix}options", array( 'option_id' => $id ), array( '%d' ) );
```

### 🟢 XSS — `includes/action-handler.php:139` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/action-handler.php
+++ b/includes/action-handler.php
@@ -139 +139 @@
+// FIX: esc_html( $config )   /* or esc_attr / wp_kses_post depending on context */
 Logs::write_log( $config->get_feed_file_name(), 'Feed Config::' . PHP_EOL . print_r( $config->get_config(), true ), 'info' );
```

### 🟢 PATH_TRAVERSAL — `includes/classes/class-woo-feed-savefile.php:138` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file/$path)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-woo-feed-savefile.php
+++ b/includes/classes/class-woo-feed-savefile.php
@@ -138 +138 @@
+// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 unlink( $file ); // phpcs:ignore
```

### 🟢 FILE_DELETE — `includes/classes/class-woo-feed-savefile.php:138` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $file/$path)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-woo-feed-savefile.php
+++ b/includes/classes/class-woo-feed-savefile.php
@@ -138 +138 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 unlink( $file ); // phpcs:ignore
```

### 🟢 LFI — `includes/classes/class-woo-feed-savefile.php:140` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file/$path)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-woo-feed-savefile.php
+++ b/includes/classes/class-woo-feed-savefile.php
@@ -140 +140 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen( $file, 'w' ); // phpcs:ignore
```

### 🟢 OPTIONS_WRITE — `includes/helper.php:1541` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $configOnly/$data/$feed_option_name)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/helper.php
+++ b/includes/helper.php
@@ -1541 +1541 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $updated = update_option( 'wf_config' . $feed_option_name, $data, false );
```

### 🟢 DESERIALIZE — `includes/helper.php:1545` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $configOnly/$data/$feed_option_name)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/helper.php
+++ b/includes/helper.php
@@ -1545 +1545 @@
+// FIX: json_decode($old_feed) OR unserialize($old_feed, ['allowed_classes' => false])
 $old_feed  = maybe_unserialize( get_option( 'wf_feed_' . $feed_option_name ) );
```

### 🟢 OPTIONS_WRITE — `includes/helper.php:1554` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $configOnly/$data/$feed_option_name)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/helper.php
+++ b/includes/helper.php
@@ -1554 +1554 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $saved2 = update_option( 'wf_feed_' . $feed_option_name, maybe_serialize( $feed_data ), false );
```

### 🟢 DESERIALIZE — `includes/helper.php:5699` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $feed_from)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/helper.php
+++ b/includes/helper.php
@@ -5699 +5699 @@
+// FIX: json_decode($base_feed) OR unserialize($base_feed, ['allowed_classes' => false])
 $base_feed = maybe_unserialize( get_option( 'wf_feed_' . $feed_from, array() ) );
```

### 🟢 PATH_TRAVERSAL — `includes/helper.php:5725` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $feed_from)]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/includes/helper.php
+++ b/includes/helper.php
@@ -5725 +5725 @@
+// FIX: sanitize_file_name( basename( $original_file ) ) + base-dir containment check
 if ( copy( $original_file, $new_file ) ) {
```

### 🔵 OPTIONS_WRITE — `admin/class-woo-feed-option-list.php:321` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches delete_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-woo-feed-option-list.php
+++ b/admin/class-woo-feed-option-list.php
@@ -321 +321 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				if ( $option && self::delete_option( $option ) ) {
```

### 🔵 OPTIONS_WRITE — `includes/helper.php:3216` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/helper.php
+++ b/includes/helper.php
@@ -3216 +3216 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				if ( update_option( $mappingOption, serialize( $mappingData ), false ) ) { // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_serialize
```

### 🔵 OPTIONS_WRITE — `includes/helper.php:3241` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/helper.php
+++ b/includes/helper.php
@@ -3241 +3241 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				if ( update_option( $mappingOption, serialize( woo_feed_array_sanitize( $_POST ) ), false ) ) { // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_serialize
```

### 🔵 OPTIONS_WRITE — `woo-feed.php:666` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/woo-feed.php
+++ b/woo-feed.php
@@ -666 +666 @@
+						// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 						if ( update_option( 'wf_schedule', wp_unslash( $wf_schedule ), false ) ) {
```

## Cross-verified false positives

### ⚫ XSS — `admin/partials/woo-feed-category-mapping.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/woo-feed-category-mapping.php
+++ b/admin/partials/woo-feed-category-mapping.php
@@ -69 +69 @@
+					// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 					<button name="<?php echo isset( $_GET['action'] ) ? esc_attr( sanitize_text_field( wp_unslash($_GET['action']) ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>" type="submit" class="button button-large button-primary woo-feed-btn-bg-gradient-blue"><?php esc_html_e( 'Save Mapping', 'woo-feed' ); ?></button>
```

### ⚫ XSS — `admin/partials/woo-feed-edit-tabs.php:107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/woo-feed-edit-tabs.php
+++ b/admin/partials/woo-feed-edit-tabs.php
@@ -107 +107 @@
+                                // FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <button name="<?php echo isset( $_GET['action'] ) ? esc_attr( sanitize_text_field( wp_unslash($_GET['action']) ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>" type="submit" class="wfbtn updatefeed woo-feed-btn-bg-gradient-blue"><?php esc_html_e( 'Update and Generate Feed', 'woo-feed' ); ?></button>
```

### ⚫ XSS — `includes/classes/class-woo-feed-list-table.php:379` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-woo-feed-list-table.php
+++ b/includes/classes/class-woo-feed-list-table.php
@@ -379 +379 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `includes/classes/class-woo-feed-list-table.php:382` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-woo-feed-list-table.php
+++ b/includes/classes/class-woo-feed-list-table.php
@@ -382 +382 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />';
```

### ⚫ XSS — `includes/classes/class-woo-feed-list-table.php:385` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-woo-feed-list-table.php
+++ b/includes/classes/class-woo-feed-list-table.php
@@ -385 +385 @@
+			// FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="post_mime_type" value="' . esc_attr( $_REQUEST['post_mime_type'] ) . '" />';
```

### ⚫ XSS — `includes/classes/class-woo-feed-list-table.php:388` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-woo-feed-list-table.php
+++ b/includes/classes/class-woo-feed-list-table.php
@@ -388 +388 @@
+			// FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="detached" value="' . esc_attr( $_REQUEST['detached'] ) . '" />';
```

---

```
======================================
Round Summary

Target:          webappick-product-feed-for-woocommerce
Version:         6.6.44
Finding:         deserialize via maybe_unserialize
Status:          likely_true_positive
Candidates:      31  FalsePositives(x-verified): 6
Root Cause:      $feed_options = maybe_unserialize( get_option( 'wf_feed_' . $filename ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

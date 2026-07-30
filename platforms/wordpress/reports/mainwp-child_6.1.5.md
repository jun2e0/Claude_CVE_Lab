# Vulnerability Scan Report — `mainwp-child` v6.1.5

- Generated: 2026-07-30 05:19:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `03b506f456fac3a2e831bd971b6c2449ba30a3069ac553056fe0c410ecaef558`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 11 |
| 🟡 likely_true_positive_semgrep | 7 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚪ needs_review | 6 |
| ⚫ likely_false_positive | 11 |

> Knowledge base has 29 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `class/class-mainwp-child-back-up-buddy.php:1132` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-back-up-buddy.php
+++ b/class/class-mainwp-child-back-up-buddy.php
@@ -1132 +1132 @@
+        // FIX: esc_html( $note )   /* or esc_attr / wp_kses_post depending on context */
         $note        = preg_replace( '/[^[:print:]]/', '', $note );
```

### 🟠 PATH_TRAVERSAL — `class/class-mainwp-child-back-up-buddy.php:1288` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `scandir`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches scandir with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches scandir

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-back-up-buddy.php
+++ b/class/class-mainwp-child-back-up-buddy.php
@@ -1288 +1288 @@
+            // FIX: sanitize_file_name( basename( $files ) ) + base-dir containment check
             $files = scandir( $root );
```

### 🟠 RCE — `class/class-mainwp-child-back-up-buddy.php:1462` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches extract with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-back-up-buddy.php
+++ b/class/class-mainwp-child-back-up-buddy.php
@@ -1462 +1462 @@
+        // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $extract_result ) + allowlist
         $extract_result = $zipbuddy->extract( \backupbuddy_core::getBackupDirectory() . $archive_file, $destination, $extractions );
```

### 🟠 LFI — `class/class-mainwp-child-back-up-buddy.php:1468` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-back-up-buddy.php
+++ b/class/class-mainwp-child-back-up-buddy.php
@@ -1468 +1468 @@
+// FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
 $file_content = file_get_contents( $destination . '/' . $temp_file ); //phpcs:ignore WordPress.WP.AlternativeFunctions
```

### 🟠 XSS — `class/class-mainwp-child-back-up-buddy.php:2536` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-back-up-buddy.php
+++ b/class/class-mainwp-child-back-up-buddy.php
@@ -2536 +2536 @@
+// FIX: esc_html( $format )   /* or esc_attr / wp_kses_post depending on context */
 echo 'Attempting to send file of size ' . \pb_backupbuddy::$format->file_size( $backup_file_size ) . ' but you only have ' . $stash_quota['quota_available_nice'] . ' available. ';
```

### 🟠 XSS — `class/class-mainwp-child-back-up-buddy.php:2708` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-back-up-buddy.php
+++ b/class/class-mainwp-child-back-up-buddy.php
@@ -2708 +2708 @@
+        // FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
         <?php echo $url; ?>
```

### 🟠 RCE — `class/class-mainwp-child-back-wp-up.php:2032` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-back-wp-up.php
+++ b/class/class-mainwp-child-back-wp-up.php
@@ -2032 +2032 @@
+                // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $handler ) + allowlist
                 call_user_func( $handler, $setting_value, $job_id );
```

### 🟠 SSRF — `class/class-mainwp-child-bulk-settings-manager.php:209` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-bulk-settings-manager.php
+++ b/class/class-mainwp-child-bulk-settings-manager.php
@@ -209 +209 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $full_url, $post_args );
```

### 🟠 SQLI — `class/class-mainwp-child-updraft-plus-backups.php:1053` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-updraft-plus-backups.php
+++ b/class/class-mainwp-child-updraft-plus-backups.php
@@ -1053 +1053 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $all_tables )   /* never interpolate raw */
             $all_tables = $wpdb_obj->get_results( 'SHOW TABLES', ARRAY_N );
```

### 🟠 DESERIALIZE — `class/class-mainwp-child-wordfence.php:2991` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-wordfence.php
+++ b/class/class-mainwp-child-wordfence.php
@@ -2991 +2991 @@
+            // FIX: json_decode($ex) OR unserialize($ex, ['allowed_classes' => false])
             $ex = unserialize( $ex ); // phpcs:ignore -- safe internal value, third party credit.
```

### 🟠 PATH_TRAVERSAL — `class/class-mainwp-clone-page.php:423` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `scandir`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches scandir with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [interprocedural (param $current_dir)]: taint reaches scandir

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-clone-page.php
+++ b/class/class-mainwp-clone-page.php
@@ -423 +423 @@
+        // FIX: sanitize_file_name( basename( $dir_files ) ) + base-dir containment check
         $dir_files      = scandir( $current_dir );
```

### 🟡 LFI — `class/class-mainwp-child-back-up-buddy.php:1897` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-back-up-buddy.php
+++ b/class/class-mainwp-child-back-up-buddy.php
@@ -1897 +1897 @@
+// FIX: use an allowlist; validate_file($lines) and restrict to a known base dir
 $lines = file_get_contents( $logFile ); //phpcs:ignore WordPress.WP.AlternativeFunctions -- // NOSONAR .
```

### 🟡 SQLI — `class/class-mainwp-child-timecapsule.php:740` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-timecapsule.php
+++ b/class/class-mainwp-child-timecapsule.php
@@ -740 +740 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $totalitems )   /* never interpolate raw */
 $totalitems = $wpdb->query( $query ); // phpcs:ignore -- safe query.
```

### 🟡 SQLI — `class/class-mainwp-child-timecapsule.php:753` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-timecapsule.php
+++ b/class/class-mainwp-child-timecapsule.php
@@ -753 +753 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 'items'      => $wpdb->get_results( $query ), // phpcs:ignore -- safe query required to achieve desired results, pull request solutions appreciated.
```

### 🟡 LFI — `class/class-mainwp-child-wordfence.php:1523` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-wordfence.php
+++ b/class/class-mainwp-child-wordfence.php
@@ -1523 +1523 @@
+// FIX: use an allowlist; validate_file($fh) and restrict to a known base dir
 $fh        = fopen( $localFile, 'w' );
```

### 🟡 SQLI — `class/class-mainwp-client-report.php:241` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-client-report.php
+++ b/class/class-mainwp-client-report.php
@@ -241 +241 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $records )   /* never interpolate raw */
 $records = \wp_mainwp_stream_get_instance()->db->query( $args );
```

### 🟡 XSS — `class/class-mainwp-clone-page.php:385` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-clone-page.php
+++ b/class/class-mainwp-clone-page.php
@@ -385 +385 @@
+// FIX: esc_html( $sCurrent )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div style="padding: 8px 12px; background-color: #e5e5e5; margin-top: 1em;">' . sprintf( esc_html__( '%1$sCurrent Directory:%2$s %3$s', 'mainwp-child' ), '<strong>', '</strong>', '<span>' . $dirparts . '</span>' ) . '</div>'; // phpcs:ignore WordPress.Security.EscapeOutput
```

### 🟡 SSRF — `class/class-mainwp-clone.php:617` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-clone.php
+++ b/class/class-mainwp-clone.php
@@ -617 +617 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get(
```

### 🟢 DESERIALIZE — `class/class-mainwp-child-pagespeed.php:650` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-pagespeed.php
+++ b/class/class-mainwp-child-pagespeed.php
@@ -650 +650 @@
+// FIX: json_decode($cpt_whitelist_arr) OR unserialize($cpt_whitelist_arr, ['allowed_classes' => false])
 $cpt_whitelist_arr = unserialize( $gpi_options['cpt_whitelist'] ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions -- unserialize usage required to achieve desired results, pull request solutions appreciated.
```

### 🟢 RCE — `class/class-mainwp-utility.php:101` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `eval`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $code)]: taint reaches eval

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-utility.php
+++ b/class/class-mainwp-utility.php
@@ -101 +101 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 $result = eval( $code ); // phpcs:ignore Squiz.PHP.Eval, Generic.PHP.ForbiddenFunctions.Found -- Required: executes user-defined PHP snippets stored in WordPress options by the MainWP Code Snippets Extension. Code is sourced from the database, not raw HTTP input; caller guards against execution during snippet management actions; output is buffered and errors handled via error_get_last(). No PHP alternative exists for dynamic code execution.
```

### ⚪ XSS — `class/class-mainwp-child-back-up-buddy.php:2182` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-back-up-buddy.php
+++ b/class/class-mainwp-child-back-up-buddy.php
@@ -2182 +2182 @@
+            // FIX: esc_html( $trigger )   /* or esc_attr / wp_kses_post depending on context */
             echo ucfirst( $trigger ) . " backup {$integrity['file']} last scanned {$scanned}.";
```

### ⚪ DESERIALIZE — `class/class-mainwp-child-timecapsule.php:1725` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-timecapsule.php
+++ b/class/class-mainwp-child-timecapsule.php
@@ -1725 +1725 @@
+        // FIX: json_decode($new) OR unserialize($new, ['allowed_classes' => false])
         $new     = unserialize( $data['wptc_auto_update_settings'] ); // phpcs:ignore -- compatible third party // NOSONARR .
```

### ⚪ DESERIALIZE — `class/class-mainwp-child-timecapsule.php:1760` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-timecapsule.php
+++ b/class/class-mainwp-child-timecapsule.php
@@ -1760 +1760 @@
+        // FIX: json_decode($new) OR unserialize($new, ['allowed_classes' => false])
         $new     = unserialize( $data['vulns_settings'] ); // phpcs:ignore -- third party compatible // NOSONARR .
```

### ⚪ DESERIALIZE — `class/class-mainwp-child-wordfence.php:3032` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-wordfence.php
+++ b/class/class-mainwp-child-wordfence.php
@@ -3032 +3032 @@
+        // FIX: json_decode($ex) OR unserialize($ex, ['allowed_classes' => false])
         $ex = unserialize( $ex ); // phpcs:ignore -- safe internal value, third party.
```

### ⚪ DESERIALIZE — `class/class-mainwp-child-wordfence.php:3054` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-wordfence.php
+++ b/class/class-mainwp-child-wordfence.php
@@ -3054 +3054 @@
+        // FIX: json_decode($ex) OR unserialize($ex, ['allowed_classes' => false])
         $ex              = unserialize( $ex ); // phpcs:ignore -- safe internal value, third party.
```

### ⚪ XSS — `class/class-mainwp-custom-post-type.php:170` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-custom-post-type.php
+++ b/class/class-mainwp-custom-post-type.php
@@ -170 +170 @@
+        // FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
         die( '<mainwp>' . base64_encode( $data ) . '</mainwp>' ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions,WordPress.Security.EscapeOutput -- base64_encode required for backwards compatibility.
```

## Cross-verified false positives

### ⚫ XSS — `class/class-mainwp-child-back-up-buddy.php:1322` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-back-up-buddy.php
+++ b/class/class-mainwp-child-back-up-buddy.php
@@ -1322 +1322 @@
+                            // FIX: esc_html( $root )   /* or esc_attr / wp_kses_post depending on context */
                             echo '<a href="#" rel="' . htmlentities( str_replace( ABSPATH, '', $root ) . $file ) . '/" title="Toggle expand...">' . htmlentities( $file ) . $return . '</a>';
```

### ⚫ XSS — `class/class-mainwp-child-back-up-buddy.php:1330` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-back-up-buddy.php
+++ b/class/class-mainwp-child-back-up-buddy.php
@@ -1330 +1330 @@
+                            // FIX: esc_html( $root )   /* or esc_attr / wp_kses_post depending on context */
                             echo '<a href="#" rel="' . htmlentities( str_replace( ABSPATH, '', $root ) . $file ) . '">' . htmlentities( $file ) . $return . '</a>';
```

### ⚫ XSS — `class/class-mainwp-child-back-wp-up.php:1166` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-back-wp-up.php
+++ b/class/class-mainwp-child-back-wp-up.php
@@ -1166 +1166 @@
+            // FIX: esc_html( $_GET['download_click_id'] )   /* or esc_attr / wp_kses_post depending on context */
             var download_click_id = <?php echo intval( $_GET['download_click_id'] );  // phpcs:ignore -- NOSONAR ?>;
```

### ⚫ XSS — `class/class-mainwp-child-server-information-base.php:689` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-server-information-base.php
+++ b/class/class-mainwp-child-server-information-base.php
@@ -689 +689 @@
+        // FIX: esc_html( $_SERVER['HTTP_ACCEPT'] )   /* or esc_attr / wp_kses_post depending on context */
         echo isset( $_SERVER['HTTP_ACCEPT'] ) ? esc_html( sanitize_text_field( wp_unslash( $_SERVER['HTTP_ACCEPT'] ) ) ) : '';
```

### ⚫ XSS — `class/class-mainwp-child-server-information-base.php:696` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-server-information-base.php
+++ b/class/class-mainwp-child-server-information-base.php
@@ -696 +696 @@
+        // FIX: esc_html( $_SERVER['HTTP_ACCEPT_CHARSET'] )   /* or esc_attr / wp_kses_post depending on context */
         echo ! empty( $_SERVER['HTTP_ACCEPT_CHARSET'] ) ? esc_html( sanitize_text_field( wp_unslash( $_SERVER['HTTP_ACCEPT_CHARSET'] ) ) ) : esc_html_e( 'N/A', 'mainwp-child' );
```

### ⚫ XSS — `class/class-mainwp-child-server-information-base.php:703` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-server-information-base.php
+++ b/class/class-mainwp-child-server-information-base.php
@@ -703 +703 @@
+        // FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
         echo ! empty( $_SERVER['HTTP_HOST'] ) ? esc_html( sanitize_text_field( wp_unslash( $_SERVER['HTTP_HOST'] ) ) ) : '';
```

### ⚫ XSS — `class/class-mainwp-child-server-information-base.php:710` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-server-information-base.php
+++ b/class/class-mainwp-child-server-information-base.php
@@ -710 +710 @@
+        // FIX: esc_html( $_SERVER['HTTP_REFERER'] )   /* or esc_attr / wp_kses_post depending on context */
         echo ! empty( $_SERVER['HTTP_REFERER'] ) ? esc_html( sanitize_text_field( wp_unslash( $_SERVER['HTTP_REFERER'] ) ) ) : '';
```

### ⚫ XSS — `class/class-mainwp-child-server-information-base.php:717` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-server-information-base.php
+++ b/class/class-mainwp-child-server-information-base.php
@@ -717 +717 @@
+        // FIX: esc_html( $_SERVER['HTTP_USER_AGENT'] )   /* or esc_attr / wp_kses_post depending on context */
         echo ! empty( $_SERVER['HTTP_USER_AGENT'] ) ? esc_html( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) ) : '';
```

### ⚫ XSS — `class/class-mainwp-child-server-information-base.php:803` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-child-server-information-base.php
+++ b/class/class-mainwp-child-server-information-base.php
@@ -803 +803 @@
+        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
         echo ! empty( $_SERVER['REQUEST_URI'] ) ? esc_html( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) ) : '';
```

### ⚫ XSS — `class/class-mainwp-clone-page.php:452` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-clone-page.php
+++ b/class/class-mainwp-clone-page.php
@@ -452 +452 @@
+                                    // FIX: esc_html( $parent )   /* or esc_attr / wp_kses_post depending on context */
                                     <a href="<?php echo esc_url( add_query_arg( array( 'dir' => rawurlencode( $parent ) ), $url ) ); ?>" title="<?php echo esc_attr( dirname( $current_dir ) ); ?>"><?php esc_html_e( 'Parent Folder', 'mainwp-child' ); ?></a>
```

### ⚫ XSS — `class/class-mainwp-clone-page.php:495` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class/class-mainwp-clone-page.php
+++ b/class/class-mainwp-clone-page.php
@@ -495 +495 @@
+        // FIX: esc_html( $current_dir )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" id="clonesite_from_server_current_dir" value="<?php echo esc_attr( $current_dir ); ?>"/>
```

---

```
======================================
Round Summary

Target:          mainwp-child
Version:         6.1.5
Finding:         xss via print
Status:          likely_true_positive
Candidates:      26  FalsePositives(x-verified): 11
Root Cause:      $note        = preg_replace( '/[^[:print:]]/', '', $note );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

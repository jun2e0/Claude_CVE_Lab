# Vulnerability Scan Report — `wp-clone-by-wp-academy` v2.4.8

- Generated: 2026-08-04 07:33:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b27c5d994e7bb4aa6155a2abb219c2b33d041284594dc8e2803be56fedf6997f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 8 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 15 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 PATH_TRAVERSAL — `lib/functions.php:235` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_put_contents with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [interprocedural (param $use_wpdb/$zipmode)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/lib/functions.php
+++ b/lib/functions.php
@@ -235 +235 @@
+        // FIX: sanitize_file_name( basename( $folderToBeZipped ) ) + base-dir containment check
         file_put_contents( $folderToBeZipped . '/file.list', serialize( wpa_wpc_get_filelist( WPCLONE_WP_CONTENT, $exclude, $skip ) ) );
```

### 🟠 XSS — `wpclone.php:149` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wpclone.php
+++ b/wpclone.php
@@ -149 +149 @@
+// FIX: esc_html( $report )   /* or esc_attr / wp_kses_post depending on context */
 echo wpa_wpc_search_n_replace_report( $report );
```

### 🟢 DESERIALIZE — `analyst/src/Core/AbstractFactory.php:15` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $raw)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/analyst/src/Core/AbstractFactory.php
+++ b/analyst/src/Core/AbstractFactory.php
@@ -15 +15 @@
+// FIX: json_decode($instance) OR unserialize($instance, ['allowed_classes' => false])
 $instance = maybe_unserialize($raw);
```

### 🟢 PATH_TRAVERSAL — `lib/functions.php:274` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $nm)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/lib/functions.php
+++ b/lib/functions.php
@@ -274 +274 @@
+// FIX: sanitize_file_name( basename( $backups[$nm] ) ) + base-dir containment check
 @unlink( WPCLONE_DIR_BACKUP . $backups[$nm]['log'] );
```

### 🟢 FILE_DELETE — `lib/functions.php:274` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $nm)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/lib/functions.php
+++ b/lib/functions.php
@@ -274 +274 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink( WPCLONE_DIR_BACKUP . $backups[$nm]['log'] );
```

### 🟢 PATH_TRAVERSAL — `lib/functions.php:280` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $nm)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/lib/functions.php
+++ b/lib/functions.php
@@ -280 +280 @@
+// FIX: sanitize_file_name( basename( $backups[$nm] ) ) + base-dir containment check
 if( ! unlink( WPCLONE_DIR_BACKUP . $backups[$nm]['name'] ) ) {
```

### 🟢 FILE_DELETE — `lib/functions.php:280` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $nm)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/lib/functions.php
+++ b/lib/functions.php
@@ -280 +280 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 if( ! unlink( WPCLONE_DIR_BACKUP . $backups[$nm]['name'] ) ) {
```

### 🟢 SQLI — `lib/functions.php:369` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $prefix/$replace/$search)]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/lib/functions.php
+++ b/lib/functions.php
@@ -369 +369 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $all_tables_mysql )   /* never interpolate raw */
 $all_tables_mysql = @$wpcdb->query( 'SHOW TABLES' );
```

### 🟢 FILE_DELETE — `lib/functions.php:442` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `filesystem_delete`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $url/$zipmode)]: taint reaches filesystem_delete

**Suggested fix (diff):**

```diff
--- a/lib/functions.php
+++ b/lib/functions.php
@@ -442 +442 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 $wp_filesystem->delete( $zipfile );
```

### 🟢 XSS — `lib/functions.php:454` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $url/$zipmode)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/functions.php
+++ b/lib/functions.php
@@ -454 +454 @@
+// FIX: esc_html( $report )   /* or esc_attr / wp_kses_post depending on context */
 echo wpa_wpc_search_n_replace_report( $report );
```

### 🟢 RCE — `lib/functions.php:532` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $zipfile/$zipmode)]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/lib/functions.php
+++ b/lib/functions.php
@@ -532 +532 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $files ) + allowlist
 $files = $z->extract( PCLZIP_OPT_PATH, $path );
```

### 🟢 LFI — `lib/functions.php:700` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $current/$new)]: taint reaches file

**Suggested fix (diff):**

```diff
--- a/lib/functions.php
+++ b/lib/functions.php
@@ -700 +700 @@
+// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 $content = file( $wpconfig );
```

### 🟢 XSS — `lib/functions.php:1015` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $data)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/functions.php
+++ b/lib/functions.php
@@ -1015 +1015 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="error">' . __( 'Error Message : ' ) . $data . '</div></br>';
```

### 🟢 PATH_TRAVERSAL — `lib/functions.php:1217` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $msg)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/lib/functions.php
+++ b/lib/functions.php
@@ -1217 +1217 @@
+// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 file_put_contents( $file, $msg, FILE_APPEND );
```

### 🟢 RCE — `lib/functions.php:1368` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $zipfile/$zipmode)]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/lib/functions.php
+++ b/lib/functions.php
@@ -1368 +1368 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $database ) + allowlist
 $database = $z->extract( PCLZIP_OPT_BY_NAME, 'wpclone_backup' . '/database.sql', PCLZIP_OPT_EXTRACT_AS_STRING );
```

### 🟢 SQLI — `lib/functions.php:1444` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $zipfile/$zipmode)]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/lib/functions.php
+++ b/lib/functions.php
@@ -1444 +1444 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $status )   /* never interpolate raw */
 $status = $wpcdb->query( $query );
```

### 🟢 SQLI — `lib/icit_srdb_replacer.php:142` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $replace/$search)]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/lib/icit_srdb_replacer.php
+++ b/lib/icit_srdb_replacer.php
@@ -142 +142 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpcdb->query( $sql );
```

### 🔵 XSS — `lib/functions.php:762` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/functions.php
+++ b/lib/functions.php
@@ -762 +762 @@
+    // FIX: esc_html( $deleteRow['msg'] )   /* or esc_attr / wp_kses_post depending on context */
     echo $deleteRow['msg'];
```

### 🟣 BROKEN_ACCESS_CONTROL — `wpclone.php:56` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpclone-ajax-uninstall`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpa_wpc_ajax_uninstall() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `lib/functions.php:31` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in wpa_db_backup_wpdb (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `lib/functions.php:105` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in wpa_db_backup_direct (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `lib/functions.php:198` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in CreateWPFullBackupZip (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `modules/new-bb-banner/misc.php:229` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler dismiss_banner is [ANY-LOGGED-IN? | CRITICAL] with guard=new_bb_banner_dismiss and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wpclone.php:155` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `privilege / auth / code`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler wpa_wpc_ajax_install_new is [ANY-LOGGED-IN? | CRITICAL+SENSITIVE] with guard=wpclone-ajax-submit and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wpclone.php:92` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler wpa_wpc_ajax_dir is [ANY-LOGGED-IN? | HIGH+SENSITIVE] with guard=wpclone-ajax-submit and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wpclone.php:101` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler wpa_wpc_ajax_delete is [ANY-LOGGED-IN? | HIGH+SENSITIVE] with guard=wpclone-ajax-submit and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `wpclone.php:116` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler wpa_wpc_ajax_uninstall is [ANY-LOGGED-IN? | HIGH+SENSITIVE] with guard=wpclone-ajax-submit and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `wpclone.php:105` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpclone.php
+++ b/wpclone.php
@@ -105 +105 @@
+        // FIX: esc_html( $_REQUEST['fileid'] )   /* or esc_attr / wp_kses_post depending on context */
         echo json_encode( DeleteWPBackupZip( $_REQUEST['fileid'] ) );
```

---

```
======================================
Round Summary

Target:          wp-clone-by-wp-academy
Version:         2.4.8
Finding:         path_traversal via file_put_contents
Status:          likely_true_positive
Candidates:      27  FalsePositives(x-verified): 1
Root Cause:      file_put_contents( $folderToBeZipped . '/file.list', serialize( wpa_wpc_get_file
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

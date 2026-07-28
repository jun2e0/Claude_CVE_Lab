# Vulnerability Scan Report — `wp-time-capsule` v1.22.27

- Generated: 2026-07-28 00:59:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7b9106c7e54a4252d096a0b56ade448f926143976a5b42bcf2344dffa669cda7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 14 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 8 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 SQLI — `Classes/ActivityLog.php:377` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/Classes/ActivityLog.php
+++ b/Classes/ActivityLog.php
@@ -377 +377 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $sub_records )   /* never interpolate raw */
 $sub_records = $this->wpdb->get_results($sql);
```

### 🟠 XSS — `wp-time-capsule.php:493` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-time-capsule.php
+++ b/wp-time-capsule.php
@@ -493 +493 @@
+	// FIX: esc_html( $processed_files )   /* or esc_attr / wp_kses_post depending on context */
 	echo $processed_files->get_this_backups_html($backupIds);
```

### 🟠 XSS — `wp-time-capsule.php:507` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/wp-time-capsule.php
+++ b/wp-time-capsule.php
@@ -507 +507 @@
+	// FIX: esc_html( $processed_files )   /* or esc_attr / wp_kses_post depending on context */
 	echo $processed_files->get_this_backups_html($backup_id, $file_name, $type = 'sibling', (int) $recursive_count);
```

### 🟡 XSS — `wp-tcapsule-bridge/wp-files/file.php:1363` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-tcapsule-bridge/wp-files/file.php
+++ b/wp-tcapsule-bridge/wp-files/file.php
@@ -1363 +1363 @@
+// FIX: esc_html( $text )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $text ?>
```

### 🟢 XSS — `Classes/ActivityLog.php:390` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/Classes/ActivityLog.php
+++ b/Classes/ActivityLog.php
@@ -390 +390 @@
+// FIX: esc_html( $detailed )   /* or esc_attr / wp_kses_post depending on context */
 die($detailed);
```

### 🟢 DESERIALIZE — `Classes/class-replace-db-links.php:617` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $data)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/Classes/class-replace-db-links.php
+++ b/Classes/class-replace-db-links.php
@@ -617 +617 @@
+// FIX: json_decode($test) OR unserialize($test, ['allowed_classes' => false])
 $test = @unserialize($data);
```

### 🟢 RCE — `S3/awswptc/aws-sdk-php/src/Credentials/CredentialProvider.php:630` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `shell_exec`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches shell_exec

**Suggested fix (diff):**

```diff
--- a/S3/awswptc/aws-sdk-php/src/Credentials/CredentialProvider.php
+++ b/S3/awswptc/aws-sdk-php/src/Credentials/CredentialProvider.php
@@ -630 +630 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $json ) + allowlist
 $json = shell_exec($credentialProcess);
```

### 🟢 DESERIALIZE — `S3_BWC/aws/aws-sdk-php/src/AwsWPTC/Common/Credentials/AbstractCredentialsDecorator.php:54` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $serialized)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/S3_BWC/aws/aws-sdk-php/src/AwsWPTC/Common/Credentials/AbstractCredentialsDecorator.php
+++ b/S3_BWC/aws/aws-sdk-php/src/AwsWPTC/Common/Credentials/AbstractCredentialsDecorator.php
@@ -54 +54 @@
+// FIX: json_decode($this) OR unserialize($this, ['allowed_classes' => false])
 $this->credentials->unserialize($serialized);
```

### 🟢 DESERIALIZE — `S3_BWC/aws/aws-sdk-php/src/AwsWPTC/Common/Credentials/RefreshableInstanceProfileCredentials.php:70` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $serialized)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/S3_BWC/aws/aws-sdk-php/src/AwsWPTC/Common/Credentials/RefreshableInstanceProfileCredentials.php
+++ b/S3_BWC/aws/aws-sdk-php/src/AwsWPTC/Common/Credentials/RefreshableInstanceProfileCredentials.php
@@ -70 +70 @@
+// FIX: json_decode($serialized['credentials']) OR unserialize($serialized['credentials'], ['allowed_classes' => false])
 parent::unserialize($serialized['credentials']);
```

### 🟢 DESERIALIZE — `S3_BWC/aws/aws-sdk-php/src/AwsWPTC/Common/Model/MultipartUpload/AbstractTransferState.php:155` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $serialized)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/S3_BWC/aws/aws-sdk-php/src/AwsWPTC/Common/Model/MultipartUpload/AbstractTransferState.php
+++ b/S3_BWC/aws/aws-sdk-php/src/AwsWPTC/Common/Model/MultipartUpload/AbstractTransferState.php
@@ -155 +155 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = unserialize($serialized);
```

### 🟢 DESERIALIZE — `S3_BWC/aws/aws-sdk-php/src/AwsWPTC/Common/Model/MultipartUpload/AbstractUploadId.php:68` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $serialized)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/S3_BWC/aws/aws-sdk-php/src/AwsWPTC/Common/Model/MultipartUpload/AbstractUploadId.php
+++ b/S3_BWC/aws/aws-sdk-php/src/AwsWPTC/Common/Model/MultipartUpload/AbstractUploadId.php
@@ -68 +68 @@
+// FIX: json_decode($this) OR unserialize($this, ['allowed_classes' => false])
 $this->loadData(unserialize($serialized));
```

### 🟢 DESERIALIZE — `S3_BWC/aws/aws-sdk-php/src/AwsWPTC/Common/Model/MultipartUpload/AbstractUploadPart.php:81` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $serialized)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/S3_BWC/aws/aws-sdk-php/src/AwsWPTC/Common/Model/MultipartUpload/AbstractUploadPart.php
+++ b/S3_BWC/aws/aws-sdk-php/src/AwsWPTC/Common/Model/MultipartUpload/AbstractUploadPart.php
@@ -81 +81 @@
+// FIX: json_decode($this) OR unserialize($this, ['allowed_classes' => false])
 $this->loadData(unserialize($serialized));
```

### 🟢 PATH_TRAVERSAL — `common-functions.php:541` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $key/$value)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/common-functions.php
+++ b/common-functions.php
@@ -541 +541 @@
+// FIX: sanitize_file_name( basename( $key ) ) + base-dir containment check
 return @file_put_contents(WPTC_WP_CONTENT_DIR . '/wptc-logs.txt', "\n -----$key------------$usr_time --- " . microtime(true) . "  ----- " . var_export($value, true) . "\n", FILE_APPEND);
```

### 🟢 PATH_TRAVERSAL — `common-functions.php:546` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $key/$value)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/common-functions.php
+++ b/common-functions.php
@@ -546 +546 @@
+// FIX: sanitize_file_name( basename( $key ) ) + base-dir containment check
 return @file_put_contents(WPTC_WP_CONTENT_DIR . '/wptc-logs.txt', "\n -----$key------- " . var_export($value, true) . "\n", FILE_APPEND);
```

### 🟢 PATH_TRAVERSAL — `common-functions.php:550` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $key/$value)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/common-functions.php
+++ b/common-functions.php
@@ -550 +550 @@
+// FIX: sanitize_file_name( basename( $key ) ) + base-dir containment check
 @file_put_contents(WPTC_WP_CONTENT_DIR . '/wptc-logs.txt', "\n -----$key----------$usr_time --- " . microtime(true) . "  ------ " . var_export(serialize($value), true) . "\n", FILE_APPEND);
```

### 🟢 XSS — `wp-tcapsule-bridge/wp-files/file.php:1318` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-tcapsule-bridge/wp-files/file.php
+++ b/wp-tcapsule-bridge/wp-files/file.php
@@ -1318 +1318 @@
+// FIX: esc_html( $port )   /* or esc_attr / wp_kses_post depending on context */
 echo ":$port";
```

### 🟢 RCE — `wp-tcapsule-bridge/wp-modified-functions.php:946` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $value)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/wp-tcapsule-bridge/wp-modified-functions.php
+++ b/wp-tcapsule-bridge/wp-modified-functions.php
@@ -946 +946 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 $value = call_user_func( $callback, $value );
```

### 🟢 XSS — `wp-time-capsule.php:3525` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/wp-time-capsule.php
+++ b/wp-time-capsule.php
@@ -3525 +3525 @@
+// FIX: esc_html( $rawResponseData )   /* or esc_attr / wp_kses_post depending on context */
 die($rawResponseData);
```

### ⚪ DESERIALIZE — `Pro/BackupBeforeUpdate/HooksHandler.php:162` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/Pro/BackupBeforeUpdate/HooksHandler.php
+++ b/Pro/BackupBeforeUpdate/HooksHandler.php
@@ -162 +162 @@
+		// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 		return empty($data) ? false : unserialize($data);
```

### ⚪ XSS — `Views/wptc-options.php:191` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/Views/wptc-options.php
+++ b/Views/wptc-options.php
@@ -191 +191 @@
+			// FIX: esc_html( $_GET['show_connect_pane'] )   /* or esc_attr / wp_kses_post depending on context */
 			<div class="block cn <?php if(isset($_GET['show_connect_pane']) && $_GET['show_connect_pane'] == 'set' || isset($_GET['not_approved']) || $is_show_connect_pane){echo 'active';}
```

### ⚪ XSS — `Views/wptc-options.php:195` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/Views/wptc-options.php
+++ b/Views/wptc-options.php
@@ -195 +195 @@
+		// FIX: esc_html( $_GET['new_backup'] )   /* or esc_attr / wp_kses_post depending on context */
 		<div class="block fb <?php if (isset($_GET['new_backup'])) {echo 'active';}
```

### ⚪ XSS — `Views/wptc-options.php:196` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/Views/wptc-options.php
+++ b/Views/wptc-options.php
@@ -196 +196 @@
+		// FIX: esc_html( $_GET['new_backup'] )   /* or esc_attr / wp_kses_post depending on context */
 		?> "><?php if (isset($_GET['new_backup'])) {echo "TAKE FIRST BACKUP";} else {echo "Take first backup";}?></div>
```

### ⚪ XSS — `Views/wptc-options.php:246` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/Views/wptc-options.php
+++ b/Views/wptc-options.php
@@ -246 +246 @@
+						// FIX: esc_html( $_GET['error'] )   /* or esc_attr / wp_kses_post depending on context */
 						<div class="l1 wptc_login_msg_div <?php if (!isset($_GET['error'])) {echo 'active';} ?> ">Login to your WP Time Capsule account below</div>
```

### ⚪ XSS — `Views/wptc-options.php:247` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/Views/wptc-options.php
+++ b/Views/wptc-options.php
@@ -247 +247 @@
+						// FIX: esc_html( $_GET['error'] )   /* or esc_attr / wp_kses_post depending on context */
 						<div class="l1 wptc_error_div  <?php if (isset($_GET['error'])) {echo 'active';} ?> "><?php
```

### ⚪ SQLI — `wp-time-capsule.php:602` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp-time-capsule.php
+++ b/wp-time-capsule.php
@@ -602 +602 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 	$result = $wpdb->query("TRUNCATE TABLE `" . $wpdb->base_prefix . "wptc_current_process`");
```

### ⚪ SQLI — `wp-time-capsule.php:1641` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp-time-capsule.php
+++ b/wp-time-capsule.php
@@ -1641 +1641 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query("UPDATE " . $wpdb->base_prefix . "wptc_processed_files SET parent_dir = '$parent_dir', is_dir = '$is_dir' WHERE backupID = '$backup_id' AND file = '$new_file'");
```

### 🟣 BROKEN_ACCESS_CONTROL — `wp-time-capsule.php:2378` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:delete_file_upload_index_file_wptc`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax delete_file_upload_index_file_wptc() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `wptc-cron-functions.php:153` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/wptc-cron-functions.php
+++ b/wptc-cron-functions.php
@@ -153 +153 @@
+		// FIX: use an allowlist; validate_file($HTTP_RAW_POST_DATA_LOCAL) and restrict to a known base dir
 		$HTTP_RAW_POST_DATA_LOCAL = file_get_contents('php://input');
```

### ⚫ DESERIALIZE — `Pro/Staging/stage-to-live/includes/class-stage-to-live.php:808` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Pro/Staging/stage-to-live/includes/class-stage-to-live.php
+++ b/Pro/Staging/stage-to-live/includes/class-stage-to-live.php
@@ -808 +808 @@
+		// FIX: json_decode($is_wptc_request) OR unserialize($is_wptc_request, ['allowed_classes' => false])
 		$is_wptc_request = @unserialize(base64_decode($_REQUEST['data']), ['allowed_classes' => false]);
```

### ⚫ XSS — `wp-tcapsule-bridge/wp-files/file.php:1370` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-tcapsule-bridge/wp-files/file.php
+++ b/wp-tcapsule-bridge/wp-files/file.php
@@ -1370 +1370 @@
+			// FIX: esc_html( $field )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="' . esc_attr($field) . '" value="' . esc_attr(wp_unslash($_POST[$field])) . '" />';
```

### ⚫ DESERIALIZE — `wp-time-capsule.php:2538` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-time-capsule.php
+++ b/wp-time-capsule.php
@@ -2538 +2538 @@
+	// FIX: json_decode($refresh_token_arr) OR unserialize($refresh_token_arr, ['allowed_classes' => false])
 	$refresh_token_arr = unserialize(wp_unslash($_POST['credsData']['g_drive_refresh_token']), ['allowed_classes' => false]);
```

### ⚫ XSS — `wp-time-capsule.php:2540` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-time-capsule.php
+++ b/wp-time-capsule.php
@@ -2540 +2540 @@
+	// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 	die(json_encode($result));
```

---

```
======================================
Round Summary

Target:          wp-time-capsule
Version:         1.22.27
Finding:         sqli via wpdb->get_results
Status:          likely_true_positive
Candidates:      27  FalsePositives(x-verified): 5
Root Cause:      $sub_records = $this->wpdb->get_results($sql);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

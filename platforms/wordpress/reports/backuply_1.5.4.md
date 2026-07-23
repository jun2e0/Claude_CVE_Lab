# Vulnerability Scan Report — `backuply` v1.5.4

- Generated: 2026-07-23 00:34:28Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `2acd213edcb31a2878bc79fc6a901bb50c9c4e9a1fb6a987978936ded8891c01`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 8 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 12 |
| ⚫ likely_false_positive | 16 |

## Findings (candidates / confirmed)

### 🟢 SSRF — `backup_ins.php:1618` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/backup_ins.php
+++ b/backup_ins.php
@@ -1618 +1618 @@
+// FIX: wp_http_validate_url( $url ) + host allowlist before the request
 wp_remote_get($url, $args);
```

### 🟢 LFI — `functions.php:1177` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $protocol)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -1177 +1177 @@
+// FIX: use an allowlist; validate_file($protocol) and restrict to a known base dir
 include_once(BACKUPLY_DIR.'/lib/'.$protocol.'.php');
```

### 🟢 LFI — `functions.php:1182` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $protocol)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -1182 +1182 @@
+// FIX: use an allowlist; validate_file($protocol) and restrict to a known base dir
 include_once(BACKUPLY_PRO_DIR . '/lib/' .$protocol . '.php');
```

### 🟢 PATH_TRAVERSAL — `functions.php:1426` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `scandir`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $location_id)]: taint reaches scandir

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -1426 +1426 @@
+// FIX: sanitize_file_name( basename( $list ) ) + base-dir containment check
 $list = @scandir($loc['full_backup_loc']);
```

### 🟢 LFI — `functions.php:1443` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $location_id)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -1443 +1443 @@
+// FIX: use an allowlist; validate_file($fh) and restrict to a known base dir
 $fh = fopen($loc['full_backup_loc'].'/'.trim($v, '/'), 'rb');
```

### 🟢 PATH_TRAVERSAL — `functions.php:1465` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $location_id)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -1465 +1465 @@
+// FIX: sanitize_file_name( basename( $v ) ) + base-dir containment check
 file_put_contents(BACKUPLY_BACKUP_DIR . $v, $file);
```

### 🟢 LFI — `restore_ins.php:2780` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $protocol)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/restore_ins.php
+++ b/restore_ins.php
@@ -2780 +2780 @@
+// FIX: use an allowlist; validate_file($protocol) and restrict to a known base dir
 include_once(__DIR__ .'/lib/'.$protocol.'.php');
```

### 🟢 LFI — `restore_ins.php:2785` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $protocol)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/restore_ins.php
+++ b/restore_ins.php
@@ -2785 +2785 @@
+// FIX: use an allowlist; validate_file($protocol) and restrict to a known base dir
 include_once(dirname(dirname(__FILE__)) . '/backuply-pro/lib/' .$protocol . '.php');
```

### 🔵 LFI — `main/ajax.php:1125` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/ajax.php
+++ b/main/ajax.php
@@ -1125 +1125 @@
+	// FIX: use an allowlist; validate_file($chunk_data) and restrict to a known base dir
 	$chunk_data = file_get_contents($_FILES['file']['tmp_name']);
```

### 🟣 BROKEN_ACCESS_CONTROL — `main/ajax.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:backuply_restore_response`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler backuply_restore_response() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main/ajax.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:backuply_create_backup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax backuply_create_backup() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main/ajax.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:backuply_stop_backup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax backuply_stop_backup() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main/ajax.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:backuply_kill_proccess`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax backuply_force_stop() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main/ajax.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:backuply_creating_session`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in
- **Rationale (cross-verification):** Authenticated ajax backuply_creating_session() writes state with no capability/ownership check (guards=['logged_in']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main/ajax.php:39` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:backuply_save_excludes`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax backuply_save_excludes() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main/ajax.php:40` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:backuply_exclude_rule_delete`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax backuply_exclude_rule_delete() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main/ajax.php:42` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:backuply_hide_backup_nag`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax backuply_hide_backup_nag() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main/ajax.php:46` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:backuply_update_quota`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax backuply_update_quota() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main/ajax.php:57` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bcloud_trial`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax backuply_bcloud_trial() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main/ajax.php:58` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:backuply_verify_trial`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax backuply_verify_trial() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main/ajax.php:59` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:backuply_trial_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax backuply_trial_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ PATH_TRAVERSAL — `main/ajax.php:1149` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches fwrite, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/ajax.php
+++ b/main/ajax.php
@@ -1149 +1149 @@
+	// FIX: sanitize_file_name( basename( $fh ) ) + base-dir containment check
 	fwrite($fh, $chunk_data);
```

### ⚫ XSS — `main/settings.php:1332` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/settings.php
+++ b/main/settings.php
@@ -1332 +1332 @@
+					// FIX: esc_html( $loc_name )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" size="50" name="location_name" id="location_name" value="<?php echo esc_attr($loc_name); ?>"/>
```

### ⚫ XSS — `main/settings.php:1340` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/settings.php
+++ b/main/settings.php
@@ -1340 +1340 @@
+					// FIX: esc_html( $protocol )   /* or esc_attr / wp_kses_post depending on context */
 					<select name="protocol" class="form-control" id="protocol" value="<?php echo  esc_attr($protocol); ?>">
```

### ⚫ XSS — `main/settings.php:1367` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/settings.php
+++ b/main/settings.php
@@ -1367 +1367 @@
+					// FIX: esc_html( $protocol )   /* or esc_attr / wp_kses_post depending on context */
 					<select name="s3_compatible" class="form-control" id="s3_compatible" value="<?php echo esc_attr($protocol); ?>">
```

### ⚫ XSS — `main/settings.php:1383` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/settings.php
+++ b/main/settings.php
@@ -1383 +1383 @@
+					// FIX: esc_html( $aws_endpoint )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" size="50" name="aws_endpoint" id="aws_endpoint" value="<?php echo esc_attr($aws_endpoint); ?>"/>
```

### ⚫ XSS — `main/settings.php:1390` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/settings.php
+++ b/main/settings.php
@@ -1390 +1390 @@
+					// FIX: esc_html( $aws_region )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" size="50" name="aws_region" id="aws_region" value="<?php echo esc_attr($aws_region); ?>"/>
```

### ⚫ XSS — `main/settings.php:1396` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/settings.php
+++ b/main/settings.php
@@ -1396 +1396 @@
+					// FIX: esc_html( $aws_access_key )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" size="50" name="aws_accessKey" id="aws_accessKey" value="<?php echo esc_attr($aws_access_key); ?>"/>
```

### ⚫ XSS — `main/settings.php:1402` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/settings.php
+++ b/main/settings.php
@@ -1402 +1402 @@
+					// FIX: esc_html( $aws_secret_key )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="password" size="50" name="aws_secretKey" id="aws_secretKey" value="<?php echo esc_attr($aws_secret_key); ?>"/>
```

### ⚫ XSS — `main/settings.php:1409` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/settings.php
+++ b/main/settings.php
@@ -1409 +1409 @@
+					// FIX: esc_html( $aws_basket_name )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" size="50" name="aws_bucketname" id="aws_bucketname" value="<?php echo esc_attr($aws_basket_name); ?>"/>
```

### ⚫ XSS — `main/settings.php:1414` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/settings.php
+++ b/main/settings.php
@@ -1414 +1414 @@
+							// FIX: esc_html( $aws_sse )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="checkbox" size="50" name="aws_sse" id="aws_sse" <?php echo !empty($aws_sse) ? esc_attr($aws_sse) : ''; ?>/>
```

### ⚫ XSS — `main/settings.php:1427` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/settings.php
+++ b/main/settings.php
@@ -1427 +1427 @@
+					// FIX: esc_html( $server_host )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" size="50" name="server_host" id="server_host" value="<?php echo esc_attr($server_host); ?>"/>
```

### ⚫ XSS — `main/settings.php:1434` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/settings.php
+++ b/main/settings.php
@@ -1434 +1434 @@
+					// FIX: esc_html( $port )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="number" size="50" name="port" id="port" value="<?php echo esc_attr($port); ?>"/>
```

### ⚫ XSS — `main/settings.php:1441` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/settings.php
+++ b/main/settings.php
@@ -1441 +1441 @@
+					// FIX: esc_html( $ftp_user )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" size="50" name="ftp_user" id="ftp_user" value="<?php echo esc_attr($ftp_user); ?>"/>
```

### ⚫ XSS — `main/settings.php:1448` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/settings.php
+++ b/main/settings.php
@@ -1448 +1448 @@
+					// FIX: esc_html( $ftp_pass )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="password" size="50" name="ftp_pass" id="ftp_pass" value="<?php echo esc_attr($ftp_pass); ?>"/>
```

### ⚫ XSS — `main/settings.php:1455` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/settings.php
+++ b/main/settings.php
@@ -1455 +1455 @@
+					// FIX: esc_html( $backup_loc )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" size="50" name="backup_loc" id="backup_loc" value="<?php echo esc_attr($backup_loc); ?>"/>
```

### ⚫ XSS — `main/settings.php:1461` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/settings.php
+++ b/main/settings.php
@@ -1461 +1461 @@
+							// FIX: esc_html( $backup_sync_infos )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="checkbox" name="backup_sync_infos" id="backup_sync_infos" <?php echo isset($backup_sync_infos) ? esc_attr($backup_sync_infos) : ''; ?> />
```

---

```
======================================
Round Summary

Target:          backuply
Version:         1.5.4
Finding:         ssrf via wp_remote
Status:          likely_true_positive_dataflow
Candidates:      21  FalsePositives(x-verified): 16
Root Cause:      wp_remote_get($url, $args);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

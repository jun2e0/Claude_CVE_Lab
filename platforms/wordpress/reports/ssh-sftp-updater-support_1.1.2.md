# Vulnerability Scan Report — `ssh-sftp-updater-support` v1.1.2

- Generated: 2026-08-06 01:18:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5813eb6fe9006e2fafd04fb7930d06bc856a845e7afd2d71162a7c43cea9ea0a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 5 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `sftp.php:88` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/sftp.php
+++ b/sftp.php
@@ -88 +88 @@
+			// FIX: use an allowlist; validate_file($credentials['private_key']) and restrict to a known base dir
 			$credentials['private_key'] = file_get_contents($_FILES['private_key_file']['tmp_name']); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- it's a file
```

### 🟢 LFI — `sftp.php:84` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/sftp.php
+++ b/sftp.php
@@ -84 +84 @@
+// FIX: use an allowlist; validate_file($credentials['private_key']) and restrict to a known base dir
 $credentials['private_key'] = file_get_contents(FTP_PRIKEY); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- user supplied constant
```

### 🟢 OPTIONS_WRITE — `sftp.php:123` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/sftp.php
+++ b/sftp.php
@@ -123 +123 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'ftp_credentials', $stored_credentials );
```

### 🟢 XSS — `sftp.php:224` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/sftp.php
+++ b/sftp.php
@@ -224 +224 @@
+// FIX: esc_html( $connection_type )   /* or esc_attr / wp_kses_post depending on context */
 <tr class="ssh_keys" valign="top" style="<?php if ( 'ssh' != $connection_type ) echo 'display:none' ?>">
```

### 🟢 XSS — `sftp.php:228` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/sftp.php
+++ b/sftp.php
@@ -228 +228 @@
+// FIX: esc_html( $connection_type )   /* or esc_attr / wp_kses_post depending on context */
 <tr class="ssh_keys" valign="top" style="<?php if ( 'ssh' != $connection_type ) echo 'display:none' ?>">
```

### 🟢 XSS — `sftp.php:238` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/sftp.php
+++ b/sftp.php
@@ -238 +238 @@
+// FIX: esc_html( $connection_type )   /* or esc_attr / wp_kses_post depending on context */
 <tr class="ssh_keys" valign="top" style="<?php if ( 'ssh' != $connection_type ) echo 'display:none' ?>">
```

### 🔵 XSS — `sftp.php:421` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/sftp.php
+++ b/sftp.php
@@ -421 +421 @@
+		// FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
 		if (!wp_verify_nonce($nonce, 'ssh-sftp-updater-support-ajax-nonce') || empty($_POST['subaction'])) die('Security check');
```

## Cross-verified false positives

### ⚫ XSS — `sftp.php:269` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sftp.php
+++ b/sftp.php
@@ -269 +269 @@
+		// FIX: esc_html( $field )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input type="hidden" name="' . esc_attr( $field ) . '" value="' . esc_attr( stripslashes( $_POST[ $field ] ) ) . '" />';
```

---

```
======================================
Round Summary

Target:          ssh-sftp-updater-support
Version:         1.1.2
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 1
Root Cause:      $credentials['private_key'] = file_get_contents($_FILES['private_key_file']['tmp
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

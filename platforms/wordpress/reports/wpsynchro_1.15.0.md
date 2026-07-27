# Vulnerability Scan Report — `wpsynchro` v1.15.0

- Generated: 2026-07-27 05:40:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f0ed86ebfd4065ae3477bb0fa3ff7a2edec6e45dd06d22a85e7df807c16182aa`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 4 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `src/API/DownloadLog.php:59` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/API/DownloadLog.php
+++ b/src/API/DownloadLog.php
@@ -59 +59 @@
+// FIX: use an allowlist; validate_file($logcontents) and restrict to a known base dir
 $logcontents .= file_get_contents($logpath . $filename);
```

### 🟡 LFI — `src/API/DownloadLogDBBackup.php:32` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/API/DownloadLogDBBackup.php
+++ b/src/API/DownloadLogDBBackup.php
@@ -32 +32 @@
+// FIX: use an allowlist; validate_file($log_contents) and restrict to a known base dir
 $log_contents = file_get_contents($log_path . $filename);
```

### 🟢 XSS — `src/API/DownloadLog.php:51` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/src/API/DownloadLog.php
+++ b/src/API/DownloadLog.php
@@ -51 +51 @@
+// FIX: esc_html( $logcontents )   /* or esc_attr / wp_kses_post depending on context */
 $logcontents .= print_r($licensing->getLicenseState(), true);
```

### 🟢 XSS — `src/API/DownloadLog.php:65` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/src/API/DownloadLog.php
+++ b/src/API/DownloadLog.php
@@ -65 +65 @@
+// FIX: esc_html( $logcontents )   /* or esc_attr / wp_kses_post depending on context */
 $logcontents .= print_r($migration_obj, true);
```

### 🟢 XSS — `src/API/DownloadLog.php:69` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/src/API/DownloadLog.php
+++ b/src/API/DownloadLog.php
@@ -69 +69 @@
+// FIX: esc_html( $logcontents )   /* or esc_attr / wp_kses_post depending on context */
 $logcontents .= print_r($job_obj, true);
```

### 🟢 HEADER_INJECTION — `src/API/DownloadLog.php:80` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/src/API/DownloadLog.php
+++ b/src/API/DownloadLog.php
@@ -80 +80 @@
+// FIX: strip CR/LF and sanitize before header( $zipfilename )
 header("Content-Disposition: attachment; filename=" . $zipfilename);
```

### ⚪ XSS — `src/Pages/AdminSetup.php:125` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Pages/AdminSetup.php
+++ b/src/Pages/AdminSetup.php
@@ -125 +125 @@
+                // FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="hidden" name="nonce" value="<?= $nonce ?>" />
```

### ⚪ XSS — `src/Pages/AdminSetup.php:159` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Pages/AdminSetup.php
+++ b/src/Pages/AdminSetup.php
@@ -159 +159 @@
+                            // FIX: esc_html( $basic_auth_username )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="text" name="basic_auth_username" value="<?= $basic_auth_username ?>" autocomplete="off" data-lpignore="true" placeholder="<?php _e('username', 'wpsynchro'); ?>">
```

### ⚪ XSS — `src/Pages/AdminSetup.php:160` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Pages/AdminSetup.php
+++ b/src/Pages/AdminSetup.php
@@ -160 +160 @@
+                            // FIX: esc_html( $basic_auth_password )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="password" name="basic_auth_password" value="<?= $basic_auth_password ?>" autocomplete="off" data-lpignore="true" placeholder="<?php _e('password', 'wpsynchro'); ?>">
```

### ⚪ XSS — `src/Pages/AdminSetup.php:168` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Pages/AdminSetup.php
+++ b/src/Pages/AdminSetup.php
@@ -168 +168 @@
+                            // FIX: esc_html( $usage_reporting )   /* or esc_attr / wp_kses_post depending on context */
                             <label><input type="checkbox" name="usage_reporting" id="usage_reporting" <?php echo ($usage_reporting ? ' checked ' : ''); ?> /> <?php _e('Allow plugin to report to developer which features are being used when doing migrations. No personal data of course.', 'wpsynchro'); ?></label>
```

## Cross-verified false positives

### ⚫ LFI — `src/API/WPSynchroService.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/API/WPSynchroService.php
+++ b/src/API/WPSynchroService.php
@@ -14 +14 @@
+        // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
         return file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          wpsynchro
Version:         1.15.0
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      10  FalsePositives(x-verified): 1
Root Cause:      $logcontents .= file_get_contents($logpath . $filename);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

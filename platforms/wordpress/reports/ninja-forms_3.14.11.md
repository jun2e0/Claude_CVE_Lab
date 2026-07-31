# Vulnerability Scan Report — `ninja-forms` v3.14.11

- Generated: 2026-07-31 11:42:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `82dfb05166efeeeed9301c1e62f7838232f751d3cdc1acfb02daed028de33c73`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 4 |
| 🔵 inconclusive_authgated | 3 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 8 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `lib/StepProcessing/menu.php:133` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/StepProcessing/menu.php
+++ b/lib/StepProcessing/menu.php
@@ -133 +133 @@
+        // FIX: esc_html( $page_title )   /* or esc_attr / wp_kses_post depending on context */
         <h2><?php echo $page_title ?></h2>
```

### 🟡 LFI — `includes/Admin/Menus/Submissions.php:465` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Menus/Submissions.php
+++ b/includes/Admin/Menus/Submissions.php
@@ -465 +465 @@
+// FIX: use an allowlist; validate_file($myfile) and restrict to a known base dir
 $myfile = file_get_contents($file_path);
```

### 🟡 SSRF — `includes/Integrations/EDD/EDD_SL_Plugin_Updater.php:486` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Integrations/EDD/EDD_SL_Plugin_Updater.php
+++ b/includes/Integrations/EDD/EDD_SL_Plugin_Updater.php
@@ -486 +486 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request    = wp_remote_post( $this->api_url, array( 'timeout' => 15, 'sslverify' => $verify_ssl, 'body' => $api_params ) );
```

### 🟡 DESERIALIZE — `includes/Integrations/EDD/EDD_SL_Plugin_Updater.php:494` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Integrations/EDD/EDD_SL_Plugin_Updater.php
+++ b/includes/Integrations/EDD/EDD_SL_Plugin_Updater.php
@@ -494 +494 @@
+// FIX: json_decode($version_info) OR unserialize($version_info, ['allowed_classes' => false])
 $version_info->sections = maybe_unserialize( $version_info->sections );
```

### 🟡 XSS — `includes/Integrations/EDD/EDD_SL_Plugin_Updater.php:510` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Integrations/EDD/EDD_SL_Plugin_Updater.php
+++ b/includes/Integrations/EDD/EDD_SL_Plugin_Updater.php
@@ -510 +510 @@
+// FIX: esc_html( $version_info )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div style="background:#fff;padding:10px;">' . $version_info->sections['changelog'] . '</div>';
```

### 🔵 LFI — `includes/Admin/Menus/ImportExport.php:63` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Menus/ImportExport.php
+++ b/includes/Admin/Menus/ImportExport.php
@@ -63 +63 @@
+        // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
         $data = file_get_contents( $_FILES[ 'nf_import_form' ][ 'tmp_name' ] );
```

### 🔵 LFI — `includes/Admin/Menus/ImportExport.php:111` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Menus/ImportExport.php
+++ b/includes/Admin/Menus/ImportExport.php
@@ -111 +111 @@
+        // FIX: use an allowlist; validate_file($import) and restrict to a known base dir
         $import = file_get_contents( $_FILES[ 'nf_import_fields' ][ 'tmp_name' ] );
```

### 🔵 XSS — `includes/Admin/Menus/Licenses.php:23` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Menus/Licenses.php
+++ b/includes/Admin/Menus/Licenses.php
@@ -23 +23 @@
-        if ( ! wp_verify_nonce( $_POST[ 'ninja_forms_license' ][ 'nonce' ], $_POST[ 'ninja_forms_license' ][ 'name' ] . "-nonce" ) ) die( __( 'Security failed', 'ninja-forms' ) ); 
+        // FIX: esc_html( $_POST[ 'ninja_forms_license' ] )   /* or esc_attr / wp_kses_post depending on context */
+        if ( ! wp_verify_nonce( $_POST[ 'ninja_forms_license' ][ 'nonce' ], $_POST[ 'ninja_forms_license' ][ 'name' ] . "-nonce" ) ) die( __( 'Security failed', 'ninja-forms' ) );
```

## Cross-verified false positives

### ⚫ XSS — `lib/StepProcessing/menu.php:107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/StepProcessing/menu.php
+++ b/lib/StepProcessing/menu.php
@@ -107 +107 @@
+        // FIX: esc_html( $_REQUEST['action'] )   /* or esc_attr / wp_kses_post depending on context */
         var nfProcessingAction = 'nf_<?php echo esc_html( $_REQUEST['action'] ); ?>';
```

---

```
======================================
Round Summary

Target:          ninja-forms
Version:         3.14.11
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 1
Root Cause:      <h2><?php echo $page_title ?></h2>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

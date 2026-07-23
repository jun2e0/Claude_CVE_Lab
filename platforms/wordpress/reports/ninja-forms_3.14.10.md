# Vulnerability Scan Report — `ninja-forms` v3.14.10

- Generated: 2026-07-23 01:34:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `705e67f973fa4a3ac2a8243f4a5b59c749839d02ebf69e7c05887da7a33ec9eb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔵 inconclusive_authgated | 3 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `lib/StepProcessing/menu.php:133` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/StepProcessing/menu.php
+++ b/lib/StepProcessing/menu.php
@@ -133 +133 @@
+        // FIX: esc_html( $page_title )   /* or esc_attr / wp_kses_post depending on context */
         <h2><?php echo $page_title ?></h2>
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
Version:         3.14.10
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      <h2><?php echo $page_title ?></h2>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

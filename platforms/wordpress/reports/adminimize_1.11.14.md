# Vulnerability Scan Report — `adminimize` v1.11.14

- Generated: 2026-07-31 06:47:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e84da45bfcbf9c58524c0981c55c7accffa3ab10b0a3bbb9eeeba7c6ae54ec44`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `adminimize.php:1306` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $options)]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/adminimize.php
+++ b/adminimize.php
@@ -1306 +1306 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_site_option( 'mw_adminimize', $options );
```

### ⚪ OPTIONS_WRITE — `adminimize.php:1793` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/adminimize.php
+++ b/adminimize.php
@@ -1793 +1793 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		add_option( 'mw_adminimize', $adminimizeoptions );
```

## Cross-verified false positives

### ⚫ LFI — `inc-setup/import.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc-setup/import.php
+++ b/inc-setup/import.php
@@ -52 +52 @@
+		// FIX: use an allowlist; validate_file($extension) and restrict to a known base dir
 		$extension = $finfo->file( $_FILES[ 'import_file' ][ 'tmp_name' ] );
```

### ⚫ XSS — `adminimize_page.php:173` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/adminimize_page.php
+++ b/adminimize_page.php
@@ -173 +173 @@
+		// FIX: esc_html( $_GET[ 'page' ] )   /* or esc_attr / wp_kses_post depending on context */
 		<form name="backend_option" method="post" id="_mw_adminimize_options" action="?page=<?php echo esc_attr( $_GET[ 'page' ] ); ?>">
```

### ⚫ XSS — `inc-options/im_export_options.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc-options/im_export_options.php
+++ b/inc-options/im_export_options.php
@@ -60 +60 @@
+				  // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				  action="?page=<?php echo esc_attr( $_GET['page'] ); ?>">
```

---

```
======================================
Round Summary

Target:          adminimize
Version:         1.11.14
Finding:         options_write via update_site_option
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 3
Root Cause:      update_site_option( 'mw_adminimize', $options );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

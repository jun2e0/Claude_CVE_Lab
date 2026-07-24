# Vulnerability Scan Report — `adminimize` v1.11.14

- Generated: 2026-07-24 15:57:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e84da45bfcbf9c58524c0981c55c7accffa3ab10b0a3bbb9eeeba7c6ae54ec44`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 LFI — `inc-setup/import.php:52` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc-setup/import.php
+++ b/inc-setup/import.php
@@ -52 +52 @@
+		// FIX: use an allowlist; validate_file($extension) and restrict to a known base dir
 		$extension = $finfo->file( $_FILES[ 'import_file' ][ 'tmp_name' ] );
```

## Cross-verified false positives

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
Finding:         lfi via file
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      $extension = $finfo->file( $_FILES[ 'import_file' ][ 'tmp_name' ] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

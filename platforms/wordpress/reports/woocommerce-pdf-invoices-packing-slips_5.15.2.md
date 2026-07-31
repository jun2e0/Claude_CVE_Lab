# Vulnerability Scan Report — `woocommerce-pdf-invoices-packing-slips` v5.15.2

- Generated: 2026-07-31 07:18:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f2a7ee5097146ac5b91ac0f736b2cae4bb5af7db5f2e9c46d189089c074cbbb5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 RCE — `includes/Tables/NumberStoreListTable.php:217` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches extract with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/includes/Tables/NumberStoreListTable.php
+++ b/includes/Tables/NumberStoreListTable.php
@@ -217 +217 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $request ) + allowlist
 		extract( WPO_WCPDF()->settings->debug->filter_fetch_request_data( $request ) );
```

### 🔵 RCE — `includes/Settings/SettingsDebug.php:405` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Settings/SettingsDebug.php
+++ b/includes/Settings/SettingsDebug.php
@@ -405 +405 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 			call_user_func_array( array( $this, $debug_tool ), array( $data ) );
```

### 🔵 LFI — `includes/Settings/SettingsDebug.php:1791` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Settings/SettingsDebug.php
+++ b/includes/Settings/SettingsDebug.php
@@ -1791 +1791 @@
+			// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 			$this->delete_number_table_data( $data['table_name'] ); // both operations require delete
```

### ⚪ RCE — `includes/Settings/SettingsDebug.php:422` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Settings/SettingsDebug.php
+++ b/includes/Settings/SettingsDebug.php
@@ -422 +422 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data ) + allowlist
 		extract( $data );
```

### ⚪ RCE — `includes/Settings/SettingsDebug.php:481` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Settings/SettingsDebug.php
+++ b/includes/Settings/SettingsDebug.php
@@ -481 +481 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data ) + allowlist
 		extract( $data );
```

### ⚪ RCE — `includes/Settings/SettingsDebug.php:570` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Settings/SettingsDebug.php
+++ b/includes/Settings/SettingsDebug.php
@@ -570 +570 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data ) + allowlist
 		extract( $data );
```

## Cross-verified false positives

### ⚫ XSS — `views/settings-page.php:198` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/settings-page.php
+++ b/views/settings-page.php
@@ -198 +198 @@
+			// FIX: esc_html( $_REQUEST['output_format'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="output_format" value="<?php echo esc_attr( sanitize_text_field( wp_unslash( ( isset( $_REQUEST['output_format'] ) && ! empty( $_REQUEST['output_format'] ) ) ? $_REQUEST['output_format'] : 'pdf' ) ) ); ?>">
```

---

```
======================================
Round Summary

Target:          woocommerce-pdf-invoices-packing-slips
Version:         5.15.2
Finding:         rce via extract
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 1
Root Cause:      extract( WPO_WCPDF()->settings->debug->filter_fetch_request_data( $request ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

# Vulnerability Scan Report — `aftership-woocommerce-tracking` v1.18.1

- Generated: 2026-08-04 12:57:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `faa58579061068a1ab09eae212c007bbed88ecde0edfe04276d6acf9a5229c23`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 4 |
| ⚫ likely_false_positive | 10 |

## Findings (candidates / confirmed)

### 🟡 LFI — `includes/class-aftership-import-csv.php:288` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-aftership-import-csv.php
+++ b/includes/class-aftership-import-csv.php
@@ -288 +288 @@
+// FIX: use an allowlist; validate_file($order_id) and restrict to a known base dir
 if ( ( $order_id = fopen( $this->file_url, 'r' ) ) !== false ) {
```

### 🟡 LFI — `includes/class-aftership-import-csv.php:321` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-aftership-import-csv.php
+++ b/includes/class-aftership-import-csv.php
@@ -321 +321 @@
+// FIX: use an allowlist; validate_file($file_handle) and restrict to a known base dir
 if ( ( $file_handle = fopen( $this->file_url, 'r' ) ) !== false ) {
```

### 🟢 OPTIONS_WRITE — `includes/api/class-aftership-api-script-tags.php:120` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/api/class-aftership-api-script-tags.php
+++ b/includes/api/class-aftership-api-script-tags.php
@@ -120 +120 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( AFTERSHIP_SCRIPT_TAGS, $options );
```

### 🟢 OPTIONS_WRITE — `includes/api/class-aftership-api-script-tags.php:180` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/api/class-aftership-api-script-tags.php
+++ b/includes/api/class-aftership-api-script-tags.php
@@ -180 +180 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( AFTERSHIP_SCRIPT_TAGS, $options );
```

### 🟢 FILE_UPLOAD — `includes/class-aftership-import-csv.php:401` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/includes/class-aftership-import-csv.php
+++ b/includes/class-aftership-import-csv.php
@@ -401 +401 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $id = wp_insert_attachment( $object, $upload['file'] );
```

### 🔵 LFI — `includes/class-aftership-import-csv.php:88` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-aftership-import-csv.php
+++ b/includes/class-aftership-import-csv.php
@@ -88 +88 @@
+		// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 		echo( wp_kses_post( nl2br( file_get_contents( $file ) ) ) );
```

### 🔵 FILE_UPLOAD — `includes/class-aftership-import-csv.php:386` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-aftership-import-csv.php
+++ b/includes/class-aftership-import-csv.php
@@ -386 +386 @@
+					// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 					$upload    = wp_handle_upload( $import, $overrides );
```

### 🔵 LFI — `includes/class-aftership-import-csv.php:644` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches fopen, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-aftership-import-csv.php
+++ b/includes/class-aftership-import-csv.php
@@ -644 +644 @@
+					// FIX: use an allowlist; validate_file($file_handle) and restrict to a known base dir
 					if ( ( $file_handle = fopen( $file_url, 'r' ) ) !== false ) {
```

### 🔵 LFI — `includes/class-aftership-import-csv.php:716` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches fopen, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-aftership-import-csv.php
+++ b/includes/class-aftership-import-csv.php
@@ -716 +716 @@
+					// FIX: use an allowlist; validate_file($file_handle) and restrict to a known base dir
 					if ( ( $file_handle = fopen( $file_url, 'r' ) ) !== false ) {
```

## Cross-verified false positives

### ⚫ LFI — `includes/api/class-aftership-api-server.php:638` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/api/class-aftership-api-server.php
+++ b/includes/api/class-aftership-api-server.php
@@ -638 +638 @@
+		// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 		return file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/class-aftership-actions.php:1219` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-aftership-actions.php
+++ b/includes/class-aftership-actions.php
@@ -1219 +1219 @@
+		// FIX: use an allowlist; validate_file($params) and restrict to a known base dir
 		$params          = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `includes/class-aftership-actions.php:1255` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-aftership-actions.php
+++ b/includes/class-aftership-actions.php
@@ -1255 +1255 @@
+		// FIX: use an allowlist; validate_file($params) and restrict to a known base dir
 		$params      = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `includes/class-aftership-fulfillment.php:110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-aftership-fulfillment.php
+++ b/includes/class-aftership-fulfillment.php
@@ -110 +110 @@
+            // FIX: use an allowlist; validate_file($params) and restrict to a known base dir
             $params          = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `includes/class-aftership-fulfillment.php:220` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-aftership-fulfillment.php
+++ b/includes/class-aftership-fulfillment.php
@@ -220 +220 @@
+            // FIX: use an allowlist; validate_file($params) and restrict to a known base dir
             $params      = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `includes/class-aftership-fulfillment.php:266` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-aftership-fulfillment.php
+++ b/includes/class-aftership-fulfillment.php
@@ -266 +266 @@
+            // FIX: use an allowlist; validate_file($params) and restrict to a known base dir
             $params      = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ XSS — `includes/class-aftership-actions.php:1102` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-aftership-actions.php
+++ b/includes/class-aftership-actions.php
@@ -1102 +1102 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			echo wp_kses_post( $this->get_automizely_aftership_tracking_column( $order->get_id() ) );
```

### ⚫ XSS — `includes/class-aftership-import-csv.php:88` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-aftership-import-csv.php
+++ b/includes/class-aftership-import-csv.php
@@ -88 +88 @@
+		// FIX: esc_html( $file )   /* or esc_attr / wp_kses_post depending on context */
 		echo( wp_kses_post( nl2br( file_get_contents( $file ) ) ) );
```

### ⚫ XSS — `includes/class-aftership-import-csv.php:1000` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-aftership-import-csv.php
+++ b/includes/class-aftership-import-csv.php
@@ -1000 +1000 @@
+										// FIX: esc_html( $file_url )   /* or esc_attr / wp_kses_post depending on context */
 										echo wp_kses_post( __( "Can not open file: <strong>{$file_url}</strong>", 'aftership-orders-tracking' ) );
```

### ⚫ XSS — `includes/class-aftership-import-csv.php:1007` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-aftership-import-csv.php
+++ b/includes/class-aftership-import-csv.php
@@ -1007 +1007 @@
+										// FIX: esc_html( $file_url )   /* or esc_attr / wp_kses_post depending on context */
 										echo wp_kses_post( __( "File not exists: <strong>{$file_url}</strong>", 'aftership-orders-tracking' ) );
```

---

```
======================================
Round Summary

Target:          aftership-woocommerce-tracking
Version:         1.18.1
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      9  FalsePositives(x-verified): 10
Root Cause:      if ( ( $order_id = fopen( $this->file_url, 'r' ) ) !== false ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

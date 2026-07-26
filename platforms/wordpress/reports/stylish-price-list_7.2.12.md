# Vulnerability Scan Report — `stylish-price-list` v7.2.12

- Generated: 2026-07-26 12:36:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c590ec4d26612dfc11414d96028578a0a2a9509c9304f54a708e574c8251389b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🔵 HEADER_INJECTION — `admin/tabs/views/tabs-form/backup-restore.php:93` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/tabs/views/tabs-form/backup-restore.php
+++ b/admin/tabs/views/tabs-form/backup-restore.php
@@ -93 +93 @@
+		// FIX: strip CR/LF and sanitize before header( $filename )
 		header( "Content-Disposition: attachment; filename=\"$filename\"" );
```

### 🔵 LFI — `admin/tabs/views/tabs-form/backup-restore.php:120` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches fopen, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/tabs/views/tabs-form/backup-restore.php
+++ b/admin/tabs/views/tabs-form/backup-restore.php
@@ -120 +120 @@
+			// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 			$file = fopen( $tmp_filename, 'r' );
```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `admin/tabs/class-stylish-price-list-tabs-form-handler.php:221` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/tabs/class-stylish-price-list-tabs-form-handler.php
+++ b/admin/tabs/class-stylish-price-list-tabs-form-handler.php
@@ -221 +221 @@
+	// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 	$file_return = wp_handle_upload( $file, array( 'test_form' => false ) );
```

### ⚫ LFI — `admin/tabs/class-stylish-price-list-tabs.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/tabs/class-stylish-price-list-tabs.php
+++ b/admin/tabs/class-stylish-price-list-tabs.php
@@ -24 +24 @@
+		    // FIX: use an allowlist; validate_file($input_args) and restrict to a known base dir
 		    $input_args              = file_get_contents( 'php://input' );
```

### ⚫ LFI — `admin/tabs/class-stylish-price-list-tabs.php:426` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/tabs/class-stylish-price-list-tabs.php
+++ b/admin/tabs/class-stylish-price-list-tabs.php
@@ -426 +426 @@
+        // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
         $data = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `admin/tabs/class-stylish-price-list-tabs.php:464` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/tabs/class-stylish-price-list-tabs.php
+++ b/admin/tabs/class-stylish-price-list-tabs.php
@@ -464 +464 @@
+		// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 		$data = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ XSS — `admin/tabs/views/tabs-form/pricelist-form.php:1332` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/tabs/views/tabs-form/pricelist-form.php
+++ b/admin/tabs/views/tabs-form/pricelist-form.php
@@ -1332 +1332 @@
+					// FIX: esc_html( $_REQUEST['id'] )   /* or esc_attr / wp_kses_post depending on context */
 					<div id="preview_content" style="padding:0;border-radius: 0;"><?php echo do_shortcode( '[pricelist id="' . absint($_REQUEST['id']) . '"]' ); ?></div>
```

### ⚫ XSS — `admin/tabs/views/tabs-form/pricelist-form.php:1904` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/tabs/views/tabs-form/pricelist-form.php
+++ b/admin/tabs/views/tabs-form/pricelist-form.php
@@ -1904 +1904 @@
+			// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 			var url= "<?php echo esc_url_raw( $_SERVER['REQUEST_URI'] ) . '&lang='; ?>"+lang;
```

---

```
======================================
Round Summary

Target:          stylish-price-list
Version:         7.2.12
Finding:         header_injection via header
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 6
Root Cause:      header( "Content-Disposition: attachment; filename=\"$filename\"" );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

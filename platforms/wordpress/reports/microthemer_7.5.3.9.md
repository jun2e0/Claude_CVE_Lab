# Vulnerability Scan Report — `microthemer` v7.5.3.9

- Generated: 2026-07-24 04:46:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fa0954d3b31f87c1d67682a86b84e83d451bb44ae97ec30515ab62c09db8a700`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 3 |
| ⚪ needs_review | 12 |
| ⚫ likely_false_positive | 9 |

## Findings (candidates / confirmed)

### 🟠 RCE — `src/Logic.php:437` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/src/Logic.php
+++ b/src/Logic.php
@@ -437 +437 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 					$result = call_user_func_array(
```

### 🟠 PATH_TRAVERSAL — `src/PackTrait.php:1035` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches unlink with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/src/PackTrait.php
+++ b/src/PackTrait.php
@@ -1035 +1035 @@
+				// FIX: sanitize_file_name( basename( $temp_zipfile ) ) + base-dir containment check
 				@unlink($temp_zipfile); // del temp file
```

### 🟠 PATH_TRAVERSAL — `src/PackTrait.php:1410` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fwrite with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/src/PackTrait.php
+++ b/src/PackTrait.php
@@ -1410 +1410 @@
+			// FIX: sanitize_file_name( basename( $write_file ) ) + base-dir containment check
 			fwrite($write_file, $data);
```

### 🟠 PATH_TRAVERSAL — `src/PackTrait.php:1444` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches copy with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/src/PackTrait.php
+++ b/src/PackTrait.php
@@ -1444 +1444 @@
+					    // FIX: sanitize_file_name( basename( $_FILES['upload_file'] ) ) + base-dir containment check
 					    and copy($_FILES['upload_file']['tmp_name'], $dest_dir . $file)) {
```

### 🟢 XSS — `src/Helper.php:23` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $message)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/src/Helper.php
+++ b/src/Helper.php
@@ -23 +23 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 $output.= ':<pre>' . print_r($data, 1) . '</pre>';
```

### 🔵 XSS — `includes/tvr-microthemer-ui.php:1664` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/tvr-microthemer-ui.php
+++ b/includes/tvr-microthemer-ui.php
@@ -1664 +1664 @@
+	// FIX: esc_html( $_GET['launch_unlock'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo 'var launchMTUnlock = ' . (isset($_GET['launch_unlock']) ? 1 : 0) . ";\n\n";
```

### 🔵 LFI — `src/Admin.php:5446` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin.php
+++ b/src/Admin.php
@@ -5446 +5446 @@
+                        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
                         if (!$json = file_get_contents($filePath)){
```

### 🔵 PATH_TRAVERSAL — `src/PackTrait.php:951` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/PackTrait.php
+++ b/src/PackTrait.php
@@ -951 +951 @@
+			// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 			if ( false === @rename( $file, $new_file ) ) {
```

### ⚪ XSS — `includes/tvr-microthemer-ui.php:211` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/tvr-microthemer-ui.php
+++ b/includes/tvr-microthemer-ui.php
@@ -211 +211 @@
+		// FIX: esc_html( $_GET['_wpnonce'] )   /* or esc_attr / wp_kses_post depending on context */
 		<span id="clean-ui-url" rel="<?php echo isset($_GET['_wpnonce']) ? 1 : 0; ?>"></span>
```

### ⚪ SSRF — `src/Admin.php:348` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin.php
+++ b/src/Admin.php
@@ -348 +348 @@
+		// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		$response = wp_remote_get($url, [
```

### ⚪ SSRF — `src/Admin.php:1022` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin.php
+++ b/src/Admin.php
@@ -1022 +1022 @@
+			// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 			$response = wp_remote_head( $url, array( 'timeout' => 3 ) );
```

### ⚪ XSS — `src/PackTrait.php:360` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/PackTrait.php
+++ b/src/PackTrait.php
@@ -360 +360 @@
+			// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 			$data.= print_r($json_data, true);
```

### ⚪ XSS — `src/PackTrait.php:362` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/PackTrait.php
+++ b/src/PackTrait.php
@@ -362 +362 @@
+			// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 			$data.= print_r($this->options, true);
```

### ⚪ PATH_TRAVERSAL — `src/PackTrait.php:363` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/PackTrait.php
+++ b/src/PackTrait.php
@@ -363 +363 @@
+			// FIX: sanitize_file_name( basename( $write_file ) ) + base-dir containment check
 			fwrite($write_file, $data);
```

### ⚪ PATH_TRAVERSAL — `src/PackTrait.php:371` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/PackTrait.php
+++ b/src/PackTrait.php
@@ -371 +371 @@
+			// FIX: sanitize_file_name( basename( $write_file ) ) + base-dir containment check
 			fwrite($write_file, $data);
```

### ⚪ LFI — `src/PackTrait.php:692` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/PackTrait.php
+++ b/src/PackTrait.php
@@ -692 +692 @@
+		// FIX: use an allowlist; validate_file($fh) and restrict to a known base dir
 		$fh = @fopen($file, 'r');
```

### ⚪ PATH_TRAVERSAL — `src/PackTrait.php:881` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/PackTrait.php
+++ b/src/PackTrait.php
@@ -881 +881 @@
+				// FIX: sanitize_file_name( basename( $write_file ) ) + base-dir containment check
 				if (fwrite($write_file, $data)) {
```

### ⚪ PATH_TRAVERSAL — `src/PackTrait.php:1185` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/PackTrait.php
+++ b/src/PackTrait.php
@@ -1185 +1185 @@
+				// FIX: sanitize_file_name( basename( $this ) ) + base-dir containment check
 				if (!unlink($this->micro_root_dir . $dir_name.'/'.$file)) {
```

### ⚪ XSS — `src/PackTrait.php:1190` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/PackTrait.php
+++ b/src/PackTrait.php
@@ -1190 +1190 @@
+						                // FIX: esc_html( $dir_name )   /* or esc_attr / wp_kses_post depending on context */
 						                $dir_name.'/'.$file) . print_r($this->file_structure, true). '</p>'
```

### ⚪ PATH_TRAVERSAL — `src/PackTrait.php:1361` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/PackTrait.php
+++ b/src/PackTrait.php
@@ -1361 +1361 @@
+			// FIX: sanitize_file_name( basename( $write_file ) ) + base-dir containment check
 			fwrite($write_file, $data);
```

## Cross-verified false positives

### ⚫ LFI — `src/AjaxPublic.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/AjaxPublic.php
+++ b/src/AjaxPublic.php
@@ -19 +19 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = json_decode(file_get_contents('php://input'), true);
```

### ⚫ XSS — `src/SettingsTrait.php:91` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/src/SettingsTrait.php
+++ b/src/SettingsTrait.php
@@ -91 +91 @@
+					// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 					print_r($_POST);
```

### ⚫ XSS — `src/AdminInitTrait.php:567` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/AdminInitTrait.php
+++ b/src/AdminInitTrait.php
@@ -567 +567 @@
+						// FIX: esc_html( $savePackage )   /* or esc_attr / wp_kses_post depending on context */
 						print_r($savePackage);
```

### ⚫ XSS — `src/AdminInitTrait.php:613` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/AdminInitTrait.php
+++ b/src/AdminInitTrait.php
@@ -613 +613 @@
+						// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 						echo $this->all_option_groups_html($section_name, $css_selector, $array);
```

### ⚫ XSS — `src/AdminInitTrait.php:623` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/AdminInitTrait.php
+++ b/src/AdminInitTrait.php
@@ -623 +623 @@
+							// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 							$data.= print_r($this->options[$section_name][$css_selector], true);
```

### ⚫ PATH_TRAVERSAL — `src/AdminInitTrait.php:624` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/AdminInitTrait.php
+++ b/src/AdminInitTrait.php
@@ -624 +624 @@
+							// FIX: sanitize_file_name( basename( $write_file ) ) + base-dir containment check
 							fwrite($write_file, $data);
```

### ⚫ SSRF — `src/Admin.php:6259` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin.php
+++ b/src/Admin.php
@@ -6259 +6259 @@
+		// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		$response = wp_remote_get( esc_url_raw($url) );
```

### ⚫ XSS — `src/AdminInitTrait.php:577` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/AdminInitTrait.php
+++ b/src/AdminInitTrait.php
@@ -577 +577 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				echo json_encode($this->installThemeoverAddon($_GET['install_tvr_addon']));
```

### ⚫ XSS — `src/AdminInitTrait.php:675` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/AdminInitTrait.php
+++ b/src/AdminInitTrait.php
@@ -675 +675 @@
+				// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 				echo json_encode($response);
```

---

```
======================================
Round Summary

Target:          microthemer
Version:         7.5.3.9
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      20  FalsePositives(x-verified): 9
Root Cause:      $result = call_user_func_array(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

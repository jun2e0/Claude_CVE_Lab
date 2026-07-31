# Vulnerability Scan Report — `wp-asset-clean-up` v1.4.0.4

- Generated: 2026-07-31 01:57:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `370ba93420b6d0b7566844958a58f4ded47ec09aa95b2e71d0014c6bcd7cd139`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 4 |
| ⚫ likely_false_positive | 22 |

> Knowledge base has 22 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `classes/Admin/CriticalCssAdmin.php:228` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/classes/Admin/CriticalCssAdmin.php
+++ b/classes/Admin/CriticalCssAdmin.php
@@ -228 +228 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 delete_option($optionToUpdateForCssContent);
```

### 🟢 OPTIONS_WRITE — `classes/Misc.php:939` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $optionName/$optionValue)]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/classes/Misc.php
+++ b/classes/Misc.php
@@ -939 +939 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 delete_option($optionName);
```

### 🟢 OPTIONS_WRITE — `classes/Misc.php:945` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $optionName/$optionValue)]: taint reaches add_option

**Suggested fix (diff):**

```diff
--- a/classes/Misc.php
+++ b/classes/Misc.php
@@ -945 +945 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 add_option($optionName, $optionValue, '', $autoload);
```

### 🟢 OPTIONS_WRITE — `classes/Misc.php:953` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $optionName/$optionValue)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/Misc.php
+++ b/classes/Misc.php
@@ -953 +953 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option($optionName, $optionValue, $autoload);
```

## Cross-verified false positives

### ⚫ HEADER_INJECTION — `classes/MainFront.php:296` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/classes/MainFront.php
+++ b/classes/MainFront.php
@@ -296 +296 @@
+            // FIX: strip CR/LF and sanitize before header( $origin )
             header('Access-Control-Allow-Origin: '.$origin); // Allow all origins since it's public
```

### ⚫ XSS — `classes/OptimiseAssets/OptimizeCommon.php:1848` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/OptimiseAssets/OptimizeCommon.php
+++ b/classes/OptimiseAssets/OptimizeCommon.php
@@ -1848 +1848 @@
+				// FIX: esc_html( $isUriRequest )   /* or esc_attr / wp_kses_post depending on context */
 				if ($isUriRequest) { echo '<br />'; }
```

### ⚫ XSS — `classes/OptimiseAssets/OptimizeCommon.php:1852` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/OptimiseAssets/OptimizeCommon.php
+++ b/classes/OptimiseAssets/OptimizeCommon.php
@@ -1852 +1852 @@
+					// FIX: esc_html( $isUriRequest )   /* or esc_attr / wp_kses_post depending on context */
 					if ($isUriRequest) { echo '<br />'; }
```

### ⚫ XSS — `classes/OptimiseAssets/OptimizeCommon.php:1858` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/OptimiseAssets/OptimizeCommon.php
+++ b/classes/OptimiseAssets/OptimizeCommon.php
@@ -1858 +1858 @@
+				// FIX: esc_html( $isUriRequest )   /* or esc_attr / wp_kses_post depending on context */
 				if ($isUriRequest) { echo '<br />'; }
```

### ⚫ XSS — `classes/OptimiseAssets/OptimizeCommon.php:1862` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/OptimiseAssets/OptimizeCommon.php
+++ b/classes/OptimiseAssets/OptimizeCommon.php
@@ -1862 +1862 @@
+					// FIX: esc_html( $isUriRequest )   /* or esc_attr / wp_kses_post depending on context */
 					if ($isUriRequest) { echo '<br />'; }
```

### ⚫ XSS — `classes/Update.php:1526` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/Update.php
+++ b/classes/Update.php
@@ -1526 +1526 @@
+// FIX: esc_html( $pageUrlPreload )   /* or esc_attr / wp_kses_post depending on context */
 echo 'The URL `'.$pageUrlPreload.'` is not valid.';
```

### ⚫ SSRF — `classes/Update.php:1542` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/classes/Update.php
+++ b/classes/Update.php
@@ -1542 +1542 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($pageUrlPreload);
```

### ⚫ XSS — `classes/Update.php:1546` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/Update.php
+++ b/classes/Update.php
@@ -1546 +1546 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo 'Error: '.$response->get_error_code();
```

### ⚫ XSS — `classes/Update.php:1549` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/Update.php
+++ b/classes/Update.php
@@ -1549 +1549 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo 'Status Code: '.wp_remote_retrieve_response_code($response).' /  Page URL (preload): ' . $pageUrlPreload . "\n\n";
```

### ⚫ SQLI — `classes/Admin/SettingsAdminOnlyForAdmin.php:204` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/Admin/SettingsAdminOnlyForAdmin.php
+++ b/classes/Admin/SettingsAdminOnlyForAdmin.php
@@ -204 +204 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $rows )   /* never interpolate raw */
 $rows = $wpdb->get_results($sqlSearchQuery, ARRAY_A);
```

### ⚫ XSS — `classes/Admin/SettingsAdminOnlyForAdmin.php:213` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/Admin/SettingsAdminOnlyForAdmin.php
+++ b/classes/Admin/SettingsAdminOnlyForAdmin.php
@@ -213 +213 @@
+// FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
 <option value="<?php echo $user->ID; ?>"><?php echo esc_html(self::userOutputRelatedToPluginAccessDd($user)); ?></option>
```

### ⚫ SSRF — `classes/AssetsManager.php:476` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/AssetsManager.php
+++ b/classes/AssetsManager.php
@@ -476 +476 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($checkUrl);
```

### ⚫ LFI — `classes/FileSystem.php:77` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $localPathToFile)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/FileSystem.php
+++ b/classes/FileSystem.php
@@ -77 +77 @@
+// FIX: use an allowlist; validate_file($localPathToFile) and restrict to a known base dir
 return @file_get_contents($localPathToFile);
```

### ⚫ SSRF — `classes/Update.php:1550` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/classes/Update.php
+++ b/classes/Update.php
@@ -1550 +1550 @@
+// FIX: wp_http_validate_url( $response['body'] ) + host allowlist before the request
 echo isset($response['body']) ? $response['body'] : 'No "body" key found from wp_remote_get(), the preload might not have triggered';
```

### ⚫ XSS — `classes/Admin/MainAdmin.php:235` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/Admin/MainAdmin.php
+++ b/classes/Admin/MainAdmin.php
@@ -235 +235 @@
+		// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 		echo 'POST DATA: '.print_r($_POST, true)."\n\n";
```

### ⚫ XSS — `classes/Admin/MainAdmin.php:235` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/Admin/MainAdmin.php
+++ b/classes/Admin/MainAdmin.php
@@ -235 +235 @@
+		// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 		echo 'POST DATA: '.print_r($_POST, true)."\n\n";
```

### ⚫ XSS — `classes/Update.php:1586` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/Update.php
+++ b/classes/Update.php
@@ -1586 +1586 @@
+		    // FIX: esc_html( $newContractedList )   /* or esc_attr / wp_kses_post depending on context */
 		    echo "<pre>" . print_r($newContractedList, true);
```

### ⚫ XSS — `classes/Update.php:1586` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/Update.php
+++ b/classes/Update.php
@@ -1586 +1586 @@
+		    // FIX: esc_html( $newContractedList )   /* or esc_attr / wp_kses_post depending on context */
 		    echo "<pre>" . print_r($newContractedList, true);
```

### ⚫ XSS — `classes/Update.php:1626` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/Update.php
+++ b/classes/Update.php
@@ -1626 +1626 @@
+	                // FIX: esc_html( $areaAllAssetsRowState )   /* or esc_attr / wp_kses_post depending on context */
 	                echo 'New State: '.$areaAllAssetsRowState.' / Handle: '.$areaAssetHandle . ' / For: '.$areaAssetHandleFor."\n";
```

### ⚫ XSS — `classes/Update.php:1629` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/Update.php
+++ b/classes/Update.php
@@ -1629 +1629 @@
+	                // FIX: esc_html( $newContractedList )   /* or esc_attr / wp_kses_post depending on context */
 	                echo "<pre>" . print_r( $newContractedList, true );
```

### ⚫ XSS — `classes/Update.php:1629` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/Update.php
+++ b/classes/Update.php
@@ -1629 +1629 @@
+	                // FIX: esc_html( $newContractedList )   /* or esc_attr / wp_kses_post depending on context */
 	                echo "<pre>" . print_r( $newContractedList, true );
```

### ⚫ XSS — `classes/Debug.php:228` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/Debug.php
+++ b/classes/Debug.php
@@ -228 +228 @@
+                                           // FIX: esc_html( $_REQUEST[$debugKey] )   /* or esc_attr / wp_kses_post depending on context */
                                            <?php if ( isset($_REQUEST[$debugKey]) ) { echo 'checked="checked"'; } ?> /> &nbsp;<?php echo esc_html($debugText); ?>
```

---

```
======================================
Round Summary

Target:          wp-asset-clean-up
Version:         1.4.0.4
Finding:         options_write via delete_option
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 22
Root Cause:      delete_option($optionToUpdateForCssContent);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

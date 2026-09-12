# Vulnerability Scan Report — `infility-global` v2.16.05

- Generated: 2026-09-12 11:29:03Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `32edaabd78b3c2e599325cafafcfada7f0346892bd58f187ef06698ba0390fec`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 33 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 61 |
| 🟣 authz_review | 6 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 6 |
| 🟣 authz_review | 6 |
| ⚪ needs_review | 21 |
| ⚫ likely_false_positive | 21 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `include/InfilityGlobalErrorRecord.php:269` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/include/InfilityGlobalErrorRecord.php
+++ b/include/InfilityGlobalErrorRecord.php
@@ -269 +269 @@
+        // FIX: strip CR/LF and sanitize before header( $origin )
         header( 'Access-Control-Allow-Origin: ' . $origin );
```

### 🟠 HEADER_INJECTION — `include/InfilityGlobalErrorRecord.php:304` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/include/InfilityGlobalErrorRecord.php
+++ b/include/InfilityGlobalErrorRecord.php
@@ -304 +304 @@
+        // FIX: strip CR/LF and sanitize before header( $origin )
         header( 'Access-Control-Allow-Origin: ' . $origin );
```

### 🟠 PATH_TRAVERSAL — `include/InfilityGlobalErrorRecord.php:320` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_put_contents with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/include/InfilityGlobalErrorRecord.php
+++ b/include/InfilityGlobalErrorRecord.php
@@ -320 +320 @@
+        // FIX: sanitize_file_name( basename( $log_file ) ) + base-dir containment check
         file_put_contents( $log_file, json_encode( $_POST, JSON_PRETTY_PRINT ) );
```

### 🟠 LFI — `include/InfilityGlobalErrorRecord.php:381` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/include/InfilityGlobalErrorRecord.php
+++ b/include/InfilityGlobalErrorRecord.php
@@ -381 +381 @@
+// FIX: use an allowlist; validate_file($obj) and restrict to a known base dir
 $obj = json_decode( file_get_contents( $file ), true );
```

### 🟠 LFI — `include/InfilityGlobalErrorRecord.php:414` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/include/InfilityGlobalErrorRecord.php
+++ b/include/InfilityGlobalErrorRecord.php
@@ -414 +414 @@
+// FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
 $file_content = file_get_contents( $file );
```

### 🟠 XSS — `include/wp_infility_table.php:55` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/wp_infility_table.php
+++ b/include/wp_infility_table.php
@@ -55 +55 @@
+                // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="hidden" name="page" value="<?php echo $_REQUEST['page'];?>" />
```

### 🟠 XSS — `include/wp_infility_table.php:63` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/wp_infility_table.php
+++ b/include/wp_infility_table.php
@@ -63 +63 @@
+                    // FIX: esc_html( $v['name'] )   /* or esc_attr / wp_kses_post depending on context */
                     <select name="<?php echo $v['name'];?>" value="<?php echo $_GET[$v['name']];?>">
```

### 🟠 XSS — `include/wp_infility_table.php:71` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/include/wp_infility_table.php
+++ b/include/wp_infility_table.php
@@ -71 +71 @@
+                    // FIX: esc_html( $v['name'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" name="<?php echo $v['name'];?>" value="<?php echo $_GET[$v['name']];?>"/>
```

### 🟠 LFI — `infility_global.php:490` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/infility_global.php
+++ b/infility_global.php
@@ -490 +490 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 include($file);
```

### 🟠 RCE — `infility_global.php:683` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/infility_global.php
+++ b/infility_global.php
@@ -683 +683 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $p_do_action ) + allowlist
 					call_user_func(['action', $p_do_action], $_POST);
```

### 🟠 RCE — `widgets/block-ip/block-ip.php:87` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches extract with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/widgets/block-ip/block-ip.php
+++ b/widgets/block-ip/block-ip.php
@@ -87 +87 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_POST ) + allowlist
 		@extract($_POST, EXTR_PREFIX_ALL, 'p');
```

### 🟠 RCE — `widgets/block-ip/block-ip.php:97` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches extract with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/widgets/block-ip/block-ip.php
+++ b/widgets/block-ip/block-ip.php
@@ -97 +97 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_POST ) + allowlist
 		@extract($_POST, EXTR_PREFIX_ALL, 'p');
```

### 🟠 RCE — `widgets/infility-chat-tool/infility-chat-tool.php:378` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches extract with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/widgets/infility-chat-tool/infility-chat-tool.php
+++ b/widgets/infility-chat-tool/infility-chat-tool.php
@@ -378 +378 @@
+        // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_POST ) + allowlist
         @extract($_POST, EXTR_PREFIX_ALL, 'p');
```

### 🟠 RCE — `widgets/infility-chat-tool/infility-chat-tool.php:388` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches extract with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/widgets/infility-chat-tool/infility-chat-tool.php
+++ b/widgets/infility-chat-tool/infility-chat-tool.php
@@ -388 +388 @@
+        // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_POST ) + allowlist
         @extract($_POST, EXTR_PREFIX_ALL, 'p');
```

### 🟠 RCE — `widgets/infility-chat-tool/infility-chat-tool.php:484` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches extract with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/widgets/infility-chat-tool/infility-chat-tool.php
+++ b/widgets/infility-chat-tool/infility-chat-tool.php
@@ -484 +484 @@
+        // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_POST ) + allowlist
         @extract($_POST, EXTR_PREFIX_ALL, 'p');
```

### 🟠 XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Engineering/Convert-Online.php:53` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Engineering/Convert-Online.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Engineering/Convert-Online.php
@@ -53 +53 @@
+                    // FIX: esc_html( $fromUnitCode )   /* or esc_attr / wp_kses_post depending on context */
                     echo "<option value=\"{$fromUnitCode}\" " . ((isset($_POST['fromUnit']) && $_POST['fromUnit'] === $fromUnitCode) ? 'selected' : '') . ">{$fromUnitName}</option>", PHP_EOL;
```

### 🟠 XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Engineering/Convert-Online.php:63` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Engineering/Convert-Online.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Engineering/Convert-Online.php
@@ -63 +63 @@
+                    // FIX: esc_html( $toUnitCode )   /* or esc_attr / wp_kses_post depending on context */
                     echo "<option value=\"{$toUnitCode}\" " . ((isset($_POST['toUnit']) && $_POST['toUnit'] === $toUnitCode) ? 'selected' : '') . ">{$toUnitName}</option>", PHP_EOL;
```

### 🟠 XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Engineering/Convert-Online.php:85` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Engineering/Convert-Online.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Engineering/Convert-Online.php
@@ -85 +85 @@
+        // FIX: esc_html( $quantity )   /* or esc_attr / wp_kses_post depending on context */
         echo "{$quantity} {$units[$_POST['category']][$fromUnit]} is {$result} {$units[$_POST['category']][$toUnit]}", PHP_EOL;
```

### 🟠 SQLI — `widgets/infility-import-data/include/infility-import-site.php:185` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->get_row with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/infility-import-site.php
+++ b/widgets/infility-import-data/include/infility-import-site.php
@@ -185 +185 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $list_row )   /* never interpolate raw */
 $list_row = $wpdb->get_row($sql,ARRAY_A);
```

### 🟠 SQLI — `widgets/infility-import-data/include/infility-import-site.php:189` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->get_row with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/infility-import-site.php
+++ b/widgets/infility-import-data/include/infility-import-site.php
@@ -189 +189 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 $row = $wpdb->get_row($sql,ARRAY_A);
```

### 🟠 LFI — `widgets/infility-import-data/include/infility-import-site.php:198` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/infility-import-site.php
+++ b/widgets/infility-import-data/include/infility-import-site.php
@@ -198 +198 @@
+// FIX: use an allowlist; validate_file($html) and restrict to a known base dir
 $html = file_get_contents($row['url']);
```

### 🟠 FILE_UPLOAD — `widgets/infility-import-data/infility-import-data.php:637` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/infility-import-data.php
+++ b/widgets/infility-import-data/infility-import-data.php
@@ -637 +637 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         if(!@move_uploaded_file($tmp, $target)){
```

### 🟠 PATH_TRAVERSAL — `widgets/infility-import-data/infility-import-data.php:638` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches copy with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/infility-import-data.php
+++ b/widgets/infility-import-data/infility-import-data.php
@@ -638 +638 @@
+            // FIX: sanitize_file_name( basename( $tmp ) ) + base-dir containment check
             if(!@copy($tmp, $target)){
```

### 🟠 LFI — `widgets/infility-import-data/infility-import-data.php:671` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/infility-import-data.php
+++ b/widgets/infility-import-data/infility-import-data.php
@@ -671 +671 @@
+            // FIX: use an allowlist; validate_file($site) and restrict to a known base dir
             if(!file_get_contents($site)){
```

### 🟠 RCE — `widgets/infility-redirect/infility-redirect.php:139` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches extract with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/widgets/infility-redirect/infility-redirect.php
+++ b/widgets/infility-redirect/infility-redirect.php
@@ -139 +139 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_POST ) + allowlist
 		@extract($_POST, EXTR_PREFIX_ALL, 'p');
```

### 🟠 RCE — `widgets/infility-redirect/infility-redirect.php:157` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches extract with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/widgets/infility-redirect/infility-redirect.php
+++ b/widgets/infility-redirect/infility-redirect.php
@@ -157 +157 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_POST ) + allowlist
 		@extract($_POST, EXTR_PREFIX_ALL, 'p');
```

### 🟠 RCE — `widgets/infility-redirect/infility-redirect.php:194` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches extract with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/widgets/infility-redirect/infility-redirect.php
+++ b/widgets/infility-redirect/infility-redirect.php
@@ -194 +194 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_POST ) + allowlist
 		@extract($_POST, EXTR_PREFIX_ALL, 'p');
```

### 🟠 RCE — `widgets/infility-redirect/infility-redirect.php:210` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches extract with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/widgets/infility-redirect/infility-redirect.php
+++ b/widgets/infility-redirect/infility-redirect.php
@@ -210 +210 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_POST ) + allowlist
 		@extract($_POST, EXTR_PREFIX_ALL, 'p');
```

### 🟠 OPEN_REDIRECT — `widgets/infility-translate-tool/infility-translate-tool.php:245` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/widgets/infility-translate-tool/infility-translate-tool.php
+++ b/widgets/infility-translate-tool/infility-translate-tool.php
@@ -245 +245 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
         if(wp_redirect($url,301, 'Infility Global - translate lang 301')){
```

### 🟠 XSS — `widgets/infility-translate-tool/infility-translate-tool.php:262` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/widgets/infility-translate-tool/infility-translate-tool.php
+++ b/widgets/infility-translate-tool/infility-translate-tool.php
@@ -262 +262 @@
+// FIX: esc_html( $default_url )   /* or esc_attr / wp_kses_post depending on context */
 echo '<link rel="alternate" hreflang="x-default" href="'.$default_url.'" />
```

### 🟠 OPTIONS_WRITE — `widgets/infility-translate-tool/infility-translate-tool.php:361` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/widgets/infility-translate-tool/infility-translate-tool.php
+++ b/widgets/infility-translate-tool/infility-translate-tool.php
@@ -361 +361 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('infility_translation_position',$position);
```

### 🟠 XSS — `widgets/keyword-pages/keyword-pages.php:409` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/widgets/keyword-pages/keyword-pages.php
+++ b/widgets/keyword-pages/keyword-pages.php
@@ -409 +409 @@
+						// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 						"url": "<?php echo home_url( $_SERVER['REQUEST_URI'] ); ?>",
```

### 🟠 SSRF — `widgets/translatepress-tools/translatepress-tools.php:173` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/widgets/translatepress-tools/translatepress-tools.php
+++ b/widgets/translatepress-tools/translatepress-tools.php
@@ -173 +173 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $url, [ 'body' => $param ] );
```

### 🟡 XSS — `widgets/infility-redirect/infility-redirect.php:295` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-redirect/infility-redirect.php
+++ b/widgets/infility-redirect/infility-redirect.php
@@ -295 +295 @@
+// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="page" value="<?=$_GET['page']?>">
```

### 🟢 OPTIONS_WRITE — `include/class/action.class.php:21` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $data); second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/include/class/action.class.php
+++ b/include/class/action.class.php
@@ -21 +21 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 is_array($data) && update_option('infility_power_by',$data);
```

### 🟢 PATH_TRAVERSAL — `widgets/keyword-pages/includes/common.php:30` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $keywords)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/widgets/keyword-pages/includes/common.php
+++ b/widgets/keyword-pages/includes/common.php
@@ -30 +30 @@
+// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 file_put_contents( $file, $code );
```

### 🟢 OPTIONS_WRITE — `widgets/translatepress-tools/translatepress-tools.php:98` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/widgets/translatepress-tools/translatepress-tools.php
+++ b/widgets/translatepress-tools/translatepress-tools.php
@@ -98 +98 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('trp_machine_translation_settings', $options);
```

### 🔵 RCE — `infility_global.php:235` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. 2 engines agree input reaches extract, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/infility_global.php
+++ b/infility_global.php
@@ -235 +235 @@
+        // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_POST ) + allowlist
         @extract($_POST, EXTR_PREFIX_ALL, 'p');
```

### 🔵 RCE — `widgets/contact-form-plugins/contact-form-plugins.php:101` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches extract, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/widgets/contact-form-plugins/contact-form-plugins.php
+++ b/widgets/contact-form-plugins/contact-form-plugins.php
@@ -101 +101 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_POST ) + allowlist
 			@extract($_POST, EXTR_PREFIX_ALL, 'p');
```

### 🔵 XSS — `widgets/infility-import-data/infility-import-data.php:423` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/infility-import-data.php
+++ b/widgets/infility-import-data/infility-import-data.php
@@ -423 +423 @@
+                    // FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="nonce" value="<?php echo $nonce;?>">
```

### 🔵 XSS — `widgets/infility-import-data/infility-import-data.php:435` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/infility-import-data.php
+++ b/widgets/infility-import-data/infility-import-data.php
@@ -435 +435 @@
+                    // FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="nonce" value="<?php echo $nonce;?>">
```

### 🔵 XSS — `widgets/infility-import-data/infility-import-data.php:474` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/infility-import-data.php
+++ b/widgets/infility-import-data/infility-import-data.php
@@ -474 +474 @@
+                    // FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="nonce" value="<?php echo $nonce;?>">
```

### 🔵 XSS — `widgets/infility-import-data/infility-import-data.php:566` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/infility-import-data.php
+++ b/widgets/infility-import-data/infility-import-data.php
@@ -566 +566 @@
+                    // FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="nonce" value="<?php echo $nonce;?>">
```

### ⚪ PATH_TRAVERSAL — `include/InfilityGlobalErrorRecord.php:474` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `scandir`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/InfilityGlobalErrorRecord.php
+++ b/include/InfilityGlobalErrorRecord.php
@@ -474 +474 @@
+                    // FIX: sanitize_file_name( basename( $names ) ) + base-dir containment check
                     $names = scandir( $dir_path . '/' . $domain );
```

### ⚪ PATH_TRAVERSAL — `include/InfilityGlobalErrorRecord.php:478` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/InfilityGlobalErrorRecord.php
+++ b/include/InfilityGlobalErrorRecord.php
@@ -478 +478 @@
+                            // FIX: sanitize_file_name( basename( $dir_path ) ) + base-dir containment check
                             unlink( $dir_path . '/' . $domain . '/' . $name );
```

### ⚪ FILE_DELETE — `include/InfilityGlobalErrorRecord.php:478` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/include/InfilityGlobalErrorRecord.php
+++ b/include/InfilityGlobalErrorRecord.php
@@ -478 +478 @@
+                            // FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
                             unlink( $dir_path . '/' . $domain . '/' . $name );
```

### ⚪ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Engineering/Convert-Online.php:37` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Engineering/Convert-Online.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Engineering/Convert-Online.php
@@ -37 +37 @@
+                    // FIX: esc_html( $category )   /* or esc_attr / wp_kses_post depending on context */
                     echo "<option value=\"{$category}\" " . ((isset($_POST['category']) && $_POST['category'] === $category) ? 'selected' : '') . ">{$category}</option>", PHP_EOL;
```

### ⚪ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php:43` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php
@@ -43 +43 @@
+                        // FIX: esc_html( $currencySymbol )   /* or esc_attr / wp_kses_post depending on context */
                         echo "<option value=\"{$currencySymbol}\" " . ((isset($_POST['currency']) && $_POST['currency'] === $currencySymbol) ? 'selected' : '') . ">{$currencyName}</option>", PHP_EOL;
```

### ⚪ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php:57` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php
@@ -57 +57 @@
+                // FIX: esc_html( $_POST['thousands'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="thousands" type="checkbox" <?php echo (isset($_POST['thousands'])) ? 'value="on"' : ''; ?> <?php echo (isset($_POST['thousands'])) ? 'checked' : ''; ?>>
```

### ⚪ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php:63` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php
@@ -63 +63 @@
+                // FIX: esc_html( $_POST['position'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="position" type="radio" value="1" <?php echo ((isset($_POST['position']) === false) || (isset($_POST['position']) && $_POST['position'] === '1')) ? 'checked' : ''; ?>>Leading
```

### ⚪ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php:64` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php
@@ -64 +64 @@
+                // FIX: esc_html( $_POST['position'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="position" type="radio" value="0" <?php echo (isset($_POST['position']) && $_POST['position'] === '0') ? 'checked' : ''; ?>>Trailing
```

### ⚪ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php:70` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php
@@ -70 +70 @@
+                // FIX: esc_html( $_POST['spacing'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="spacing" type="radio" value="1" <?php echo (isset($_POST['spacing']) && $_POST['spacing'] === '1') ? 'checked' : ''; ?>>Yes
```

### ⚪ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php:71` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php
@@ -71 +71 @@
+                // FIX: esc_html( $_POST['spacing'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="spacing" type="radio" value="0" <?php echo ((isset($_POST['spacing']) === false) || (isset($_POST['spacing']) && $_POST['spacing'] === '0')) ? 'checked' : ''; ?>>No
```

### ⚪ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php:43` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php
@@ -43 +43 @@
+                        // FIX: esc_html( $currencySymbol )   /* or esc_attr / wp_kses_post depending on context */
                         echo "<option value=\"{$currencySymbol}\" " . ((isset($_POST['currency']) && $_POST['currency'] === $currencySymbol) ? 'selected' : '') . ">{$currencyName}</option>", PHP_EOL;
```

### ⚪ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php:57` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php
@@ -57 +57 @@
+                // FIX: esc_html( $_POST['thousands'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="thousands" type="checkbox" <?php echo (isset($_POST['thousands'])) ? 'value="on"' : ''; ?> <?php echo (isset($_POST['thousands'])) ? 'checked' : ''; ?>>
```

### ⚪ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php:63` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php
@@ -63 +63 @@
+                // FIX: esc_html( $_POST['position'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="position" type="radio" value="1" <?php echo ((isset($_POST['position']) === false) || (isset($_POST['position']) && $_POST['position'] === '1')) ? 'checked' : ''; ?>>Leading
```

### ⚪ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php:64` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php
@@ -64 +64 @@
+                // FIX: esc_html( $_POST['position'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="position" type="radio" value="0" <?php echo (isset($_POST['position']) && $_POST['position'] === '0') ? 'checked' : ''; ?>>Trailing
```

### ⚪ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php:70` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php
@@ -70 +70 @@
+                // FIX: esc_html( $_POST['spacing'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="spacing" type="radio" value="1" <?php echo (isset($_POST['spacing']) && $_POST['spacing'] === '1') ? 'checked' : ''; ?>>Yes
```

### ⚪ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php:71` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php
@@ -71 +71 @@
+                // FIX: esc_html( $_POST['spacing'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="spacing" type="radio" value="0" <?php echo ((isset($_POST['spacing']) === false) || (isset($_POST['spacing']) && $_POST['spacing'] === '0')) ? 'checked' : ''; ?>>No
```

### ⚪ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Number.php:37` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Number.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Number.php
@@ -37 +37 @@
+                // FIX: esc_html( $_POST['thousands'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="thousands" type="checkbox" <?php echo (isset($_POST['thousands'])) ? 'value="on"' : ''; ?> <?php echo (isset($_POST['thousands'])) ? 'checked' : ''; ?>>
```

### ⚪ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Percentage.php:56` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Percentage.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Percentage.php
@@ -56 +56 @@
+            // FIX: esc_html( $helper )   /* or esc_attr / wp_kses_post depending on context */
             $helper->log('echo (string) $mask;');
```

### ⚪ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Scientific.php:56` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Scientific.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Scientific.php
@@ -56 +56 @@
+            // FIX: esc_html( $helper )   /* or esc_attr / wp_kses_post depending on context */
             $helper->log('echo (string) $mask;');
```

### ⚪ LFI — `widgets/infility-wpai/Preview/Chat.php:752` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-wpai/Preview/Chat.php
+++ b/widgets/infility-wpai/Preview/Chat.php
@@ -752 +752 @@
+                    // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
                     $content = file_get_contents($resolved);
```

### ⚪ PATH_TRAVERSAL — `widgets/infility-wpai/Preview/Chat.php:802` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-wpai/Preview/Chat.php
+++ b/widgets/infility-wpai/Preview/Chat.php
@@ -802 +802 @@
+                    // FIX: sanitize_file_name( basename( $bytes ) ) + base-dir containment check
                     $bytes = file_put_contents($resolved, $content);
```

### 🟣 BROKEN_ACCESS_CONTROL — `widgets/elementor-tab/elementor-tab.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:get_posts_for_editor`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler get_posts_for_editor_ajax() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `widgets/elementor-tab/elementor-tab.php:40` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:get_posts_with_pagination`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler get_posts_with_pagination_ajax() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `widgets/infility-chat-tool/infility-chat-tool.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:update_chat_tool_click`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler update_chat_tool_click() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `widgets/infility-chat-tool/infility-chat-tool.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:update_chat_tool_click`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update_chat_tool_click() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `widgets/infility-form/infility-form.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:InfilityGlobal_InfilityForm_set_options`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax set_options() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `widgets/infility-translate-tool/infility-translate-tool.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:translate_position`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax translate_position() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `widgets/infility-import-data/include/infility-import-excel.php:86` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $list_data reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `widgets/infility-import-data/include/infility-import-site.php:185` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $list_row reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `widgets/infility-import-data/include/infility-import-site.php:189` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $row reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `widgets/infility-import-data/include/infility-import-site.php:701` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $list_data reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `widgets/infility-import-data/include/infility-import-site.php:708` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $total_num reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `widgets/infility-import-data/include/infility-import-site.php:711` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $finish_num reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `widgets/infility-redirect/infility-redirect.php:231` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $row reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `infility_global.php:552` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=SHORTCODE, key=infility_power_by)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/infility-redirect/infility-redirect.php:285` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=MainDomain)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/infility-redirect/infility-redirect.php:399` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=MainDomain)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/progress-bar/progress-bar.php:63` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/translatepress-tools/setting_page.php:33` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=trp_machine_translation_settings)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/translatepress-tools/setting_page.php:37` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=trp_machine_translation_settings)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/translatepress-tools/setting_page.php:41` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=trp_machine_translation_settings)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Engineering/Convert-Online.php:37` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Engineering/Convert-Online.php:53` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Engineering/Convert-Online.php:63` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Engineering/Convert-Online.php:85` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php:43` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php:57` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php:63` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php:64` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php:70` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php:71` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php:43` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php:57` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php:63` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php:64` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php:70` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php:71` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Number.php:37` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/infility-redirect/infility-redirect.php:295` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/infility-redirect/infility-redirect.php:296` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `widgets/keyword-pages/keyword-pages.php:409` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `include/InfilityGlobalErrorRecord.php:263` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in save_js_error (reach=FRONTEND) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `include/InfilityGlobalErrorRecord.php:300` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in save_cf7_record (reach=FRONTEND) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `widgets/block-ip/block-ip.php:31` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in edit_wp_config (reach=FRONTEND) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `widgets/infility-import-data/infility-import-data.php:621` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in import_seo (reach=AJAX-AUTH) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `widgets/infility-translate-tool/infility-translate-tool.php:366` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in install_plugin_zip (reach=AJAX-AUTH) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `widgets/keyword-pages/includes/ajax.php:78` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in save_keyword_list (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `infility_global.php:513` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=infility_api_secret, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `widgets/infility-translate-tool/infility-translate-tool.php:361` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=infility_translation_position, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `infility_global.php:615` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in api_login_check - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `infility_global.php:616` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in api_login_check - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `infility_global.php:634` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in api_login_check - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `infility_global.php:635` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in api_login_check - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `widgets/infility-form/infility-form.php:165` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler set_options is [NO-GUARD | CRITICAL] with guard=wp_ajax_InfilityGlobal_InfilityForm_set_options and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `widgets/infility-translate-tool/infility-translate-tool.php:340` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `privilege / auth / code`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler open_translation is [NO-GUARD | CRITICAL] with guard=wp_ajax_open_translation and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `widgets/infility-chat-tool/infility-chat-tool.php:377` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler infility_chat_tool_ajax is [NO-GUARD | HIGH] with guard=wp_ajax_infility_chat_tool and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `widgets/infility-chat-tool/infility-chat-tool.php:21` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler update_chat_tool_click is [NO-GUARD | HIGH] with guard=wp_ajax_nopriv_update_chat_tool_click,wp_ajax_update_chat_tool_click and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `widgets/infility-form/infility-form.php:178` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler clear_cache is [NO-GUARD | HIGH] with guard=wp_ajax_InfilityGlobal_InfilityForm_clear_cache and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `widgets/infility-import-data/include/infility-import-site.php:5` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler search_site_category is [NO-GUARD | HIGH] with guard=wp_ajax_search_site_category and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `widgets/infility-import-data/include/infility-import-site.php:94` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler search_site_product is [NO-GUARD | HIGH] with guard=wp_ajax_search_site_product and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `widgets/infility-import-data/include/infility-import-site.php:227` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler search_site_blogs is [NO-GUARD | HIGH] with guard=wp_ajax_search_site_blogs and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `widgets/infility-import-data/include/infility-import-site.php:176` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler get_site_products is [NO-GUARD | HIGH] with guard=wp_ajax_get_site_products and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `widgets/infility-import-data/include/infility-import-site.php:325` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler get_site_blogs is [NO-GUARD | HIGH] with guard=wp_ajax_get_site_blogs and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `widgets/infility-import-data/include/infility-import-site.php:389` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler add_term is [NO-GUARD | HIGH] with guard=wp_ajax_add_term and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `widgets/infility-import-data/include/infility-import-site.php:445` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler add_post is [NO-GUARD | HIGH] with guard=wp_ajax_add_post and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `widgets/infility-import-data/include/infility-import-excel.php:81` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler add_excel_post is [NO-GUARD | HIGH] with guard=wp_ajax_add_excel_post and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `widgets/infility-import-data/include/infility-import-file.php:74` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler import_main_image is [NO-GUARD | HIGH] with guard=wp_ajax_import_main_image and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `widgets/infility-redirect/infility-redirect.php:137` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler infility_redirect_ajax is [NO-GUARD | HIGH] with guard=wp_ajax_infility_redirect and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ PATH_TRAVERSAL — `include/InfilityGlobalErrorRecord.php:363` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `scandir`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches scandir

**Suggested fix (diff):**

```diff
--- a/include/InfilityGlobalErrorRecord.php
+++ b/include/InfilityGlobalErrorRecord.php
@@ -363 +363 @@
+// FIX: sanitize_file_name( basename( $names ) ) + base-dir containment check
 $names = scandir( $target_dir );
```

### ⚫ PATH_TRAVERSAL — `include/InfilityGlobalErrorRecord.php:394` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `scandir`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches scandir

**Suggested fix (diff):**

```diff
--- a/include/InfilityGlobalErrorRecord.php
+++ b/include/InfilityGlobalErrorRecord.php
@@ -394 +394 @@
+// FIX: sanitize_file_name( basename( $names ) ) + base-dir containment check
 $names = scandir( $target_dir );
```

### ⚫ XSS — `widgets/contact-form-plugins/contact-form-plugins.php:167` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/widgets/contact-form-plugins/contact-form-plugins.php
+++ b/widgets/contact-form-plugins/contact-form-plugins.php
@@ -167 +167 @@
+										// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 										<option value="<? the_ID(); ?>" url='<?php echo esc_url($url)?>' <? selected(get_the_ID(),(int)$_GET['post_id']) ?>><?php the_title(); ?></option>
```

### ⚫ XSS — `widgets/infility-chat-tool/infility-chat-tool.php:160` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-chat-tool/infility-chat-tool.php
+++ b/widgets/infility-chat-tool/infility-chat-tool.php
@@ -160 +160 @@
+                // FIX: esc_html( $current_url )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="<?php echo esc_url($current_url)?>&do=edit" class="page-title-action"><?php echo __('Add','infility-global');?></a>
```

### ⚫ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Basic4/45_Quadratic_equation_solver.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Basic4/45_Quadratic_equation_solver.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Basic4/45_Quadratic_equation_solver.php
@@ -24 +24 @@
+                // FIX: esc_html( $_POST['A'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="A" type="text" size="8" value="<?php echo (isset($_POST['A'])) ? htmlentities($_POST['A'], Settings::htmlEntityFlags()) : ''; ?>">
```

### ⚫ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Basic4/45_Quadratic_equation_solver.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Basic4/45_Quadratic_equation_solver.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Basic4/45_Quadratic_equation_solver.php
@@ -32 +32 @@
+                // FIX: esc_html( $_POST['B'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="B" type="text" size="8" value="<?php echo (isset($_POST['B'])) ? htmlentities($_POST['B'], Settings::htmlEntityFlags()) : ''; ?>">
```

### ⚫ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Basic4/45_Quadratic_equation_solver.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Basic4/45_Quadratic_equation_solver.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Basic4/45_Quadratic_equation_solver.php
@@ -39 +39 @@
+                // FIX: esc_html( $_POST['C'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="C" type="text" size="8" value="<?php echo (isset($_POST['C'])) ? htmlentities($_POST['C'], Settings::htmlEntityFlags()) : ''; ?>">
```

### ⚫ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Engineering/Convert-Online.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Engineering/Convert-Online.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Engineering/Convert-Online.php
@@ -45 +45 @@
+            // FIX: esc_html( $_POST['quantity'] )   /* or esc_attr / wp_kses_post depending on context */
             <input name="quantity" type="text" size="8" value="<?php echo (isset($_POST['quantity'])) ? htmlentities($_POST['quantity'], Settings::htmlEntityFlags()) : '1.0'; ?>">
```

### ⚫ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php
@@ -32 +32 @@
+                // FIX: esc_html( $_POST['number'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="number" type="text" size="8" value="<?php echo (isset($_POST['number'])) ? htmlentities($_POST['number'], Settings::htmlEntityFlags()) : '1234.5678'; ?>">
```

### ⚫ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Accounting.php
@@ -51 +51 @@
+                // FIX: esc_html( $_POST['decimals'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="decimals" type="number" size="2" min="0" max="14" value="<?php echo (isset($_POST['decimals'])) ? htmlentities($_POST['decimals'], Settings::htmlEntityFlags()) : '2'; ?>">
```

### ⚫ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php
@@ -32 +32 @@
+                // FIX: esc_html( $_POST['number'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="number" type="text" size="8" value="<?php echo (isset($_POST['number'])) ? htmlentities($_POST['number'], Settings::htmlEntityFlags()) : '1234.5678'; ?>">
```

### ⚫ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Currency.php
@@ -51 +51 @@
+                // FIX: esc_html( $_POST['decimals'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="decimals" type="number" size="2" min="0" max="14" value="<?php echo (isset($_POST['decimals'])) ? htmlentities($_POST['decimals'], Settings::htmlEntityFlags()) : '2'; ?>">
```

### ⚫ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Number.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Number.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Number.php
@@ -22 +22 @@
+                // FIX: esc_html( $_POST['number'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="number" type="text" size="8" value="<?php echo (isset($_POST['number'])) ? htmlentities($_POST['number'], Settings::htmlEntityFlags()) : '1234.5678'; ?>">
```

### ⚫ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Number.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Number.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Number.php
@@ -31 +31 @@
+                // FIX: esc_html( $_POST['decimals'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="decimals" type="number" size="2" min="0" max="14" value="<?php echo (isset($_POST['decimals'])) ? htmlentities($_POST['decimals'], Settings::htmlEntityFlags()) : '2'; ?>">
```

### ⚫ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Percentage.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Percentage.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Percentage.php
@@ -22 +22 @@
+                // FIX: esc_html( $_POST['number'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="number" type="text" size="8" value="<?php echo (isset($_POST['number'])) ? htmlentities($_POST['number'], Settings::htmlEntityFlags()) : '1234.5678'; ?>">
```

### ⚫ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Percentage.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Percentage.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Percentage.php
@@ -31 +31 @@
+                // FIX: esc_html( $_POST['decimals'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="decimals" type="number" size="2" min="0" max="14" value="<?php echo (isset($_POST['decimals'])) ? htmlentities($_POST['decimals'], Settings::htmlEntityFlags()) : '2'; ?>">
```

### ⚫ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Scientific.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Scientific.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Scientific.php
@@ -22 +22 @@
+                // FIX: esc_html( $_POST['number'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="number" type="text" size="8" value="<?php echo (isset($_POST['number'])) ? htmlentities($_POST['number'], Settings::htmlEntityFlags()) : '1234.5678'; ?>">
```

### ⚫ XSS — `widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Scientific.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Scientific.php
+++ b/widgets/infility-import-data/include/PhpSpreadsheet/samples/Wizards/NumberFormat/Scientific.php
@@ -31 +31 @@
+                // FIX: esc_html( $_POST['decimals'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="decimals" type="number" size="2" min="0" max="14" value="<?php echo (isset($_POST['decimals'])) ? htmlentities($_POST['decimals'], Settings::htmlEntityFlags()) : '2'; ?>">
```

### ⚫ BROKEN_ACCESS_CONTROL — `widgets/infility-import-data/include/infility-import-site.php:982` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis nonce: handler get_post_detail is [NO-GUARD | HIGH] with guard=wp_ajax_get_post_detail and no capability check

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `widgets/infility-import-data/include/infility-import-site.php:1087` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis nonce: handler search_category_page is [NO-GUARD | HIGH] with guard=wp_ajax_search_category_page and no capability check

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `widgets/infility-import-data/include/infility-import-site.php:1160` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis nonce: handler search_category_post is [NO-GUARD | HIGH] with guard=wp_ajax_search_category_post and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          infility-global
Version:         2.16.05
Finding:         header_injection via header
Status:          likely_true_positive
Candidates:      131  FalsePositives(x-verified): 21
Root Cause:      header( 'Access-Control-Allow-Origin: ' . $origin );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

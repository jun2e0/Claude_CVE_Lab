# Vulnerability Scan Report — `wordfence` v8.2.2

- Generated: 2026-07-17 02:23:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ce799b7dbb05e61fd5cc43fb8de83daeb356d8655637c44777e1863fa3555cbe`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 7 |
| 🔵 inconclusive_authgated | 3 |
| ⚪ needs_review | 6 |
| ⚫ likely_false_positive | 20 |

> Knowledge base has 36 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 XSS — `lib/wordfenceClass.php:1465` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -1465 +1465 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wfView::create(
```

### 🟡 XSS — `lib/wordfenceClass.php:2159` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -2159 +2159 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wfView::create('common/unsubscribe', array(
```

### 🟡 XSS — `lib/wordfenceClass.php:2168` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -2168 +2168 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wfView::create('common/unsubscribe', array(
```

### 🟡 XSS — `lib/wordfenceClass.php:2193` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -2193 +2193 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wfView::create('common/license', array(
```

### 🟡 LFI — `lib/wordfenceClass.php:5513` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -5513 +5513 @@
+// FIX: use an allowlist; validate_file($cont) and restrict to a known base dir
 $cont = @file_get_contents($localFile);
```

### 🟡 LFI — `lib/wordfenceClass.php:5614` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -5614 +5614 @@
+// FIX: use an allowlist; validate_file($localFile) and restrict to a known base dir
 readfile($localFile);
```

### 🟡 XSS — `lib/wordfenceClass.php:5646` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -5646 +5646 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 echo wfView::create('waf/debug', $data);
```

### 🔵 RCE — `lib/wordfenceClass.php:1750` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -1750 +1750 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $returnArr ) + allowlist
 		$returnArr = call_user_func('wordfence::ajax_' . $func . '_callback');
```

### 🔵 PATH_TRAVERSAL — `lib/wordfenceClass.php:2260` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -2260 +2260 @@
+							// FIX: sanitize_file_name( basename( $source ) ) + base-dir containment check
 							if (copy($source, $destination)) {
```

### 🔵 LFI — `lib/wordfenceClass.php:2263` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -2263 +2263 @@
+								// FIX: use an allowlist; validate_file($sp) and restrict to a known base dir
 								$sp = @fopen($source, "rb");
```

### ⚪ LFI — `lib/wfUtils.php:567` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/wfUtils.php
+++ b/lib/wfUtils.php
@@ -567 +567 @@
+				// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 				$data = file_get_contents('php://input'); //Available if the encoding type is not multipart/form-data; it can only be read once prior to PHP 5.6 so we save it in $HTTP_RAW_POST_DATA for WP Core and others
```

### ⚪ SQLI — `lib/wordfenceClass.php:551` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -551 +551 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 			$result = $wpdb->get_row("SHOW FIELDS FROM {$ptable} where field = 'IP'");
```

### ⚪ SQLI — `lib/wordfenceClass.php:559` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -559 +559 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 			$result = $wpdb->get_row("SHOW FIELDS FROM {$ptable} where field = 'IP'");
```

### ⚪ XSS — `lib/wordfenceClass.php:1599` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -1599 +1599 @@
+			// FIX: esc_html( $hid )   /* or esc_attr / wp_kses_post depending on context */
 			if (!is_string($hid) || !preg_match('/^\d+$/', $hid)) { exit(); }
```

### ⚪ SSRF — `lib/wordfenceClass.php:3509` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -3509 +3509 @@
-			$result = wp_remote_get(WORDFENCE_HACKATTEMPT_URL_SEC . 'hackAttempt/?k=' . rawurlencode(wfConfig::get('apiKey')) . 
+			// FIX: wp_http_validate_url( $result ) + host allowlist before the request
+			$result = wp_remote_get(WORDFENCE_HACKATTEMPT_URL_SEC . 'hackAttempt/?k=' . rawurlencode(wfConfig::get('apiKey')) .
```

### ⚪ PATH_TRAVERSAL — `lib/wordfenceClass.php:4901` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -4901 +4901 @@
+						// FIX: sanitize_file_name( basename( $bytes ) ) + base-dir containment check
 						$bytes = fwrite($fh, $result['fileContent']);
```

## Cross-verified false positives

### ⚫ XSS — `lib/diffResult.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/diffResult.php
+++ b/lib/diffResult.php
@@ -14 +14 @@
+// FIX: esc_html( $_GET['file'] )   /* or esc_attr / wp_kses_post depending on context */
 <tr><td><?php esc_html_e('Filename:', 'wordfence') ?></td><td><?php echo wp_kses($_GET['file'], array()); ?></td></tr>
```

### ⚫ XSS — `lib/menu_firewall_blocking_options.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/menu_firewall_blocking_options.php
+++ b/lib/menu_firewall_blocking_options.php
@@ -24 +24 @@
+					 // FIX: esc_html( $backPage )   /* or esc_attr / wp_kses_post depending on context */
 					 data-prop-back-link="<?php echo esc_attr($backPage->url()); ?>"
```

### ⚫ XSS — `lib/menu_firewall_blocking_options.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/menu_firewall_blocking_options.php
+++ b/lib/menu_firewall_blocking_options.php
@@ -25 +25 @@
+					 // FIX: esc_html( $backPage )   /* or esc_attr / wp_kses_post depending on context */
 					 data-prop-back-link-label="<?php echo esc_attr(sprintf(/* translators: page label */ __('Back to %s', 'wordfence'), $backPage->label())) ?>"
```

### ⚫ XSS — `lib/menu_firewall_blocking_options.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/menu_firewall_blocking_options.php
+++ b/lib/menu_firewall_blocking_options.php
@@ -26 +26 @@
+					 // FIX: esc_html( $backPage )   /* or esc_attr / wp_kses_post depending on context */
 					 data-prop-back-link-label-x-s="<?php echo esc_attr($backPage->label()) ?>"
```

### ⚫ XSS — `lib/menu_firewall_waf_options.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/menu_firewall_waf_options.php
+++ b/lib/menu_firewall_waf_options.php
@@ -15 +15 @@
+					 // FIX: esc_html( $backPage )   /* or esc_attr / wp_kses_post depending on context */
 					 data-prop-back-link="<?php echo esc_attr($backPage->url()); ?>"
```

### ⚫ XSS — `lib/menu_firewall_waf_options.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/menu_firewall_waf_options.php
+++ b/lib/menu_firewall_waf_options.php
@@ -16 +16 @@
+					 // FIX: esc_html( $backPage )   /* or esc_attr / wp_kses_post depending on context */
 					 data-prop-back-link-label="<?php echo esc_attr(sprintf(/* translators: page label */ __('Back to %s', 'wordfence'), $backPage->label())) ?>"
```

### ⚫ XSS — `lib/menu_firewall_waf_options.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/menu_firewall_waf_options.php
+++ b/lib/menu_firewall_waf_options.php
@@ -17 +17 @@
+					 // FIX: esc_html( $backPage )   /* or esc_attr / wp_kses_post depending on context */
 					 data-prop-back-link-label-x-s="<?php echo esc_attr($backPage->label()) ?>"
```

### ⚫ XSS — `lib/menu_scanner_options.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/menu_scanner_options.php
+++ b/lib/menu_scanner_options.php
@@ -26 +26 @@
+					 // FIX: esc_html( $backPage )   /* or esc_attr / wp_kses_post depending on context */
 					 data-prop-back-link="<?php echo esc_attr($backPage->url()); ?>"
```

### ⚫ XSS — `lib/menu_scanner_options.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/menu_scanner_options.php
+++ b/lib/menu_scanner_options.php
@@ -27 +27 @@
+					 // FIX: esc_html( $backPage )   /* or esc_attr / wp_kses_post depending on context */
 					 data-prop-back-link-label="<?php echo esc_attr(sprintf(/* translators: page label */ __('Back to %s', 'wordfence'), $backPage->label())) ?>"
```

### ⚫ XSS — `lib/menu_scanner_options.php:28` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/menu_scanner_options.php
+++ b/lib/menu_scanner_options.php
@@ -28 +28 @@
+					 // FIX: esc_html( $backPage )   /* or esc_attr / wp_kses_post depending on context */
 					 data-prop-back-link-label-x-s="<?php echo esc_attr($backPage->label()) ?>"
```

### ⚫ XSS — `lib/menu_wordfence_central.php:125` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/menu_wordfence_central.php
+++ b/lib/menu_wordfence_central.php
@@ -125 +125 @@
+		// FIX: esc_html( $_GET['grant'] )   /* or esc_attr / wp_kses_post depending on context */
 		var authGrant = '<?php echo esc_js(isset($_GET['grant']) ? $_GET['grant'] : '') ?>';
```

### ⚫ SQLI — `lib/wfLog.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/wfLog.php
+++ b/lib/wfLog.php
@@ -50 +50 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		if ($wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$table} WHERE IP = {$ipHex} AND identifier = %s AND expiration >= UNIX_TIMESTAMP()", hash('sha256', $UA, true)))) {
```

### ⚫ SQLI — `lib/wfLog.php:76` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/wfLog.php
+++ b/lib/wfLog.php
@@ -76 +76 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		if ($wpdb->get_var($wpdb->prepare("INSERT IGNORE INTO {$table} (IP, identifier, expiration) VALUES ({$ipHex}, %s, UNIX_TIMESTAMP() + 86400)", hash('sha256', $UA, true)))) {
```

### ⚫ SQLI — `lib/wordfenceClass.php:2014` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -2014 +2014 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $ws )   /* never interpolate raw */
 			$ws = $wpdb->get_results($wpdb->prepare("SELECT ID, user_login FROM $wpdb->users WHERE user_email = %s", $email));
```

### ⚫ SQLI — `lib/wordfenceClass.php:5027` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -5027 +5027 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		if ($wpdb->query($wpdb->prepare("DELETE FROM {$table_options} WHERE option_name = %s", $issue['data']['option_name']))) {
```

### ⚫ SQLI — `lib/wordfenceClass.php:5490` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -5490 +5490 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $option_value )   /* never interpolate raw */
 		$option_value = $wpdb->get_var($wpdb->prepare("SELECT option_value FROM {$table_options} WHERE option_name = %s", $option_name));
```

### ⚫ XSS — `lib/wordfenceClass.php:5552` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -5552 +5552 @@
+			// FIX: esc_html( $result['errorMsg'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo wp_kses($result['errorMsg'], array());
```

### ⚫ XSS — `lib/wordfenceClass.php:6199` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -6199 +6199 @@
+		// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 		<div id="<?php echo esc_attr($id) ?>" class="notice notice-warning">
```

### ⚫ XSS — `lib/wordfenceClass.php:6203` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -6203 +6203 @@
+				// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="wf-btn wf-btn-default wf-btn-sm wf-dismiss-link" href="#" onclick="<?php echo esc_attr('wordfenceExt.hideNoticeForUser(' . json_encode($id) . '); return false;') ?>"><?php esc_html_e('Dismiss', 'wordfence') ?></a>
```

### ⚫ XSS — `modules/login-security/classes/controller/wordfencels.php:233` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/login-security/classes/controller/wordfencels.php
+++ b/modules/login-security/classes/controller/wordfencels.php
@@ -233 +233 @@
+		// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<div id="<?php echo esc_attr(Controller_Notices::PERSISTENT_NOTICE_STANDALONE_DISCONTINUING) ?>" class="notice notice-warning <?php if (!(isset($_GET['page']) && $_GET['page'] == 'WFLS')): ?>is-dismissible<?php endif; ?> wfls-persistent-notice">
```

---

```
======================================
Round Summary

Target:          wordfence
Version:         8.2.2
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      16  FalsePositives(x-verified): 20
Root Cause:      echo wfView::create(
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```

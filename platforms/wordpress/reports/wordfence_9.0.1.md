# Vulnerability Scan Report — `wordfence` v9.0.1

- Generated: 2026-09-13 02:50:08Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bb3a25ddafacc41490671fee45cbe0c638e53ca3fe71d5b4f7964dbd5e841ebf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟡 likely_true_positive_semgrep | 6 |
| 🔶 axis_review | 10 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 9 |
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 23 |

> Knowledge base has 36 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `lib/wordfenceClass.php:1600` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -1600 +1600 @@
+			// FIX: esc_html( $hid )   /* or esc_attr / wp_kses_post depending on context */
 			if (!is_string($hid) || !preg_match('/^\d+$/', $hid)) { exit(); }
```

### 🟠 AUTH_BYPASS — `lib/wordfenceClass.php:1776` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `loose_secret_compare`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches loose_secret_compare with no sanitizer/guard on the path. Dataflow: AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches loose_secret_compare

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -1776 +1776 @@
+		// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 		if ($password == false) { return $errors; }
```

### 🟠 XSS — `lib/wordfenceClass.php:5837` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -5837 +5837 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 echo wfView::create('waf/debug', $data);
```

### 🟡 XSS — `lib/wordfenceClass.php:1472` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -1472 +1472 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wfView::create(
```

### 🟡 XSS — `lib/wordfenceClass.php:2160` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -2160 +2160 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wfView::create('common/unsubscribe', array(
```

### 🟡 XSS — `lib/wordfenceClass.php:2169` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -2169 +2169 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wfView::create('common/unsubscribe', array(
```

### 🟡 XSS — `lib/wordfenceClass.php:2194` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -2194 +2194 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wfView::create('common/license', array(
```

### 🟡 LFI — `lib/wordfenceClass.php:5704` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -5704 +5704 @@
+// FIX: use an allowlist; validate_file($cont) and restrict to a known base dir
 $cont = @file_get_contents($localFile);
```

### 🟡 LFI — `lib/wordfenceClass.php:5805` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -5805 +5805 @@
+// FIX: use an allowlist; validate_file($localFile) and restrict to a known base dir
 readfile($localFile);
```

### 🟢 RCE — `lib/wfI18n.php:15` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $arguments)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/lib/wfI18n.php
+++ b/lib/wfI18n.php
@@ -15 +15 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $method ) + allowlist
 return call_user_func([self::WAF_CLASS, $method], ...$arguments);
```

### 🟢 LFI — `lib/wfLog.php:2141` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $path)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/lib/wfLog.php
+++ b/lib/wfLog.php
@@ -2141 +2141 @@
+// FIX: use an allowlist; validate_file($fh) and restrict to a known base dir
 $fh = @fopen($path, 'r');
```

### 🟢 HEADER_INJECTION — `lib/wfLog.php:2161` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $path)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/lib/wfLog.php
+++ b/lib/wfLog.php
@@ -2161 +2161 @@
+// FIX: strip CR/LF and sanitize before header( $path )
 header('Content-Disposition: attachment; filename="' . basename($path));
```

### 🟢 XSS — `lib/wfLog.php:2164` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $path)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/wfLog.php
+++ b/lib/wfLog.php
@@ -2164 +2164 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 echo $data;
```

### 🟢 RCE — `lib/wordfenceClass.php:1738` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -1738 +1738 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $handler['permissions'] ) + allowlist
 if (!call_user_func($handler['permissions'])) {
```

### 🟢 SQLI — `models/block/wfBlock.php:1188` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $ip)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/models/block/wfBlock.php
+++ b/models/block/wfBlock.php
@@ -1188 +1188 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $rows )   /* never interpolate raw */
 $rows = $wpdb->get_results("SELECT * FROM `{$blocksTable}` WHERE `IP` = {$ipHex}", ARRAY_A);
```

### 🟢 RCE — `modules/login-security/classes/controller/ajax.php:265` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/modules/login-security/classes/controller/ajax.php
+++ b/modules/login-security/classes/controller/ajax.php
@@ -265 +265 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $parameters['handler'] ) + allowlist
 call_user_func($parameters['handler']);
```

### 🟢 OPTIONS_WRITE — `modules/login-security/classes/model/settings/wpoptions.php:25` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $key/$value)]: taint reaches add_option

**Suggested fix (diff):**

```diff
--- a/modules/login-security/classes/model/settings/wpoptions.php
+++ b/modules/login-security/classes/model/settings/wpoptions.php
@@ -25 +25 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 add_option($key, $value, '', $autoload);
```

### 🟢 OPTIONS_WRITE — `modules/login-security/classes/model/settings/wpoptions.php:30` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $key/$value)]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/modules/login-security/classes/model/settings/wpoptions.php
+++ b/modules/login-security/classes/model/settings/wpoptions.php
@@ -30 +30 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_network_option(null, $key, $value);
```

### 🔵 RCE — `lib/wordfenceClass.php:1751` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches call_user_func, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -1751 +1751 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $returnArr ) + allowlist
 		$returnArr = call_user_func('wordfence::ajax_' . $func . '_callback');
```

### 🔵 PATH_TRAVERSAL — `lib/wordfenceClass.php:2261` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -2261 +2261 @@
+							// FIX: sanitize_file_name( basename( $source ) ) + base-dir containment check
 							if (copy($source, $destination)) {
```

### 🔵 LFI — `lib/wordfenceClass.php:2264` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -2264 +2264 @@
+								// FIX: use an allowlist; validate_file($sp) and restrict to a known base dir
 								$sp = @fopen($source, "rb");
```

### ⚪ RCE — `lib/wfUtils.php:1757` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/wfUtils.php
+++ b/lib/wfUtils.php
@@ -1757 +1757 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data ) + allowlist
 		extract($data);
```

### ⚪ SQLI — `lib/wordfenceClass.php:553` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -553 +553 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 			$result = $wpdb->get_row("SHOW FIELDS FROM {$ptable} where field = 'IP'");
```

### ⚪ SQLI — `lib/wordfenceClass.php:561` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -561 +561 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 			$result = $wpdb->get_row("SHOW FIELDS FROM {$ptable} where field = 'IP'");
```

### ⚪ PATH_TRAVERSAL — `lib/wordfenceClass.php:5092` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -5092 +5092 @@
+						// FIX: sanitize_file_name( basename( $bytes ) ) + base-dir containment check
 						$bytes = fwrite($fh, $result['fileContent']);
```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/wordfenceClass.php:1247` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wordfence_wafStatus`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ajax_wafStatus_callback() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/reports/activity-report-email-inline.php:22` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=blog_charset)

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `lib/wfUtils.php:4096` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in createFromEnvironment (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `lib/wordfenceClass.php:5234` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in ajax_fixFPD_callback (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `lib/wordfenceClass.php:7507` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in ajax_disableDirectoryListing_callback (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `lib/wfCentralAPI.php:283` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wordfenceCentralJWT, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `lib/wfLicense.php:391` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `lib/wordfenceClass.php:3511` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=loginSec_countFailMins, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `lib/wordfenceClass.php:6394` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `modules/login-security/classes/controller/totp.php:40` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from SLASHED-REQUEST in activate_2fa - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `lib/menu_scanner_credentials.php:58` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `runtime-decided call`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler @file:lib\menu_scanner_credentials.php is [ANY-LOGGED-IN? | HIGH] with guard=wp-ajax and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `lib/wfUtils.php:567` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/wfUtils.php
+++ b/lib/wfUtils.php
@@ -567 +567 @@
+				// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 				$data = file_get_contents('php://input'); //Available if the encoding type is not multipart/form-data; it can only be read once prior to PHP 5.6 so we save it in $HTTP_RAW_POST_DATA for WP Core and others
```

### ⚫ SSRF — `lib/wfCredentialsController.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $login/$password)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/lib/wfCredentialsController.php
+++ b/lib/wfCredentialsController.php
@@ -69 +69 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get(sprintf(WORDFENCE_BREACH_URL_BASE_SEC . "%s.txt", $prefix), $args);
```

### ⚫ SSRF — `lib/wordfenceClass.php:3700` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -3700 +3700 @@
-			$result = wp_remote_get(WORDFENCE_HACKATTEMPT_URL_SEC . 'hackAttempt/?k=' . rawurlencode(wfConfig::get('apiKey')) . 
+			// FIX: wp_http_validate_url( $result ) + host allowlist before the request
+			$result = wp_remote_get(WORDFENCE_HACKATTEMPT_URL_SEC . 'hackAttempt/?k=' . rawurlencode(wfConfig::get('apiKey')) .
```

### ⚫ XSS — `lib/diffResult.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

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
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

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
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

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
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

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
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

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
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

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
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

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
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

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
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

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
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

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
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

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
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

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
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/wfLog.php
+++ b/lib/wfLog.php
@@ -76 +76 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		if ($wpdb->get_var($wpdb->prepare("INSERT IGNORE INTO {$table} (IP, identifier, expiration) VALUES ({$ipHex}, %s, UNIX_TIMESTAMP() + 86400)", hash('sha256', $UA, true)))) {
```

### ⚫ SQLI — `lib/wordfenceClass.php:2015` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -2015 +2015 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $ws )   /* never interpolate raw */
 			$ws = $wpdb->get_results($wpdb->prepare("SELECT ID, user_login FROM $wpdb->users WHERE user_email = %s", $email));
```

### ⚫ SQLI — `lib/wordfenceClass.php:5218` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -5218 +5218 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		if ($wpdb->query($wpdb->prepare("DELETE FROM {$table_options} WHERE option_name = %s", $issue['data']['option_name']))) {
```

### ⚫ SQLI — `lib/wordfenceClass.php:5681` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -5681 +5681 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $option_value )   /* never interpolate raw */
 		$option_value = $wpdb->get_var($wpdb->prepare("SELECT option_value FROM {$table_options} WHERE option_name = %s", $option_name));
```

### ⚫ XSS — `lib/wordfenceClass.php:5743` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -5743 +5743 @@
+			// FIX: esc_html( $result['errorMsg'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo wp_kses($result['errorMsg'], array());
```

### ⚫ XSS — `lib/wordfenceClass.php:6408` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -6408 +6408 @@
+		// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 		<div id="<?php echo esc_attr($id) ?>" class="notice notice-warning">
```

### ⚫ XSS — `lib/wordfenceClass.php:6412` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/wordfenceClass.php
+++ b/lib/wordfenceClass.php
@@ -6412 +6412 @@
+				// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="wf-btn wf-btn-default wf-btn-sm wf-dismiss-link" href="#" onclick="<?php echo esc_attr('wordfenceExt.hideNoticeForUser(' . json_encode($id) . '); return false;') ?>"><?php esc_html_e('Dismiss', 'wordfence') ?></a>
```

### ⚫ XSS — `modules/login-security/classes/controller/wordfencels.php:598` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/login-security/classes/controller/wordfencels.php
+++ b/modules/login-security/classes/controller/wordfencels.php
@@ -598 +598 @@
+		// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<div id="<?php echo esc_attr(Controller_Notices::PERSISTENT_NOTICE_STANDALONE_DISCONTINUING) ?>" class="notice notice-warning <?php if (!(isset($_GET['page']) && $_GET['page'] == 'WFLS')): ?>is-dismissible<?php endif; ?> wfls-persistent-notice">
```

---

```
======================================
Round Summary

Target:          wordfence
Version:         9.0.1
Finding:         xss via die/exit
Status:          likely_true_positive
Candidates:      36  FalsePositives(x-verified): 23
Root Cause:      if (!is_string($hid) || !preg_match('/^\d+$/', $hid)) { exit(); }
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

# Vulnerability Scan Report — `ip-based-login` v2.4.5

- Generated: 2026-08-23 07:55:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ebb0aafb73eee882fb87b150177414be4a01237c476e4d0dcfefacb79adc8d98`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 3 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 13 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `init.php:228` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $log)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -228 +228 @@
+// FIX: sanitize_file_name( basename( $debug_file ) ) + base-dir containment check
 file_put_contents($debug_file, '['.date('r').'] '.$log."\n", FILE_APPEND);
```

### 🔵 LFI — `init.php:1194` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -1194 +1194 @@
+			// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 			if (($handle = fopen($_FILES['ipbl_import_file']['tmp_name'], "r")) !== false) {
```

### 🔵 XSS — `init.php:1476` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -1476 +1476 @@
+			  // FIX: esc_html( $_POST['ipbl_settings_but'] )   /* or esc_attr / wp_kses_post depending on context */
 			  <input type="checkbox" <?php if(!isset($_POST['ipbl_settings_but']) && !empty($ipbl_settings['ip_session']) || ipbl_is_checked('ip_session_checkbox')) echo 'checked="checked"'; ?> name="ip_session_checkbox" id="ip_session_checkbox" /> <?php echo __('Select the checkbox to destroy the session if the session IP is changed.','ip-based-login'); ?> <br />
```

### 🔵 XSS — `init.php:1485` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -1485 +1485 @@
+			  // FIX: esc_html( $_POST['ipbl_settings_but'] )   /* or esc_attr / wp_kses_post depending on context */
 			  <input type="checkbox" <?php if(!isset($_POST['ipbl_settings_but']) && !empty($ipbl_settings['debug']) || ipbl_is_checked('debug_checkbox')) echo 'checked="checked"'; ?> name="debug_checkbox" id="debug_checkbox" /> <?php echo __('Enable debug mode only for debugging purpose and disable it after that.','ip-based-login'); ?> <br />
```

### 🔵 XSS — `init.php:1508` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -1508 +1508 @@
+		// FIX: esc_html( $ipbl_sync_settings['apikey'] )   /* or esc_attr / wp_kses_post depending on context */
 		<div class="postbox" id="ipbl_sync_settings_form" style="display:<?php echo (!empty($ipbl_sync_settings['apikey']) || !empty($_POST['apikey']) ? 'block' : 'none') ?>">
```

### 🔵 XSS — `init.php:1533` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -1533 +1533 @@
-			  <input type="text" size="40" value="<?php echo((isset($_POST['apikey']) ? trim($_POST['apikey']) : (!empty($ipbl_sync_settings['apikey']) ? esc_attr($ipbl_sync_settings['apikey']) : ''))); ?>" name="apikey" id="apikey" <?php echo $disabled_field; ?> /> 
+			  // FIX: esc_html( $_POST['apikey'] )   /* or esc_attr / wp_kses_post depending on context */
+			  <input type="text" size="40" value="<?php echo((isset($_POST['apikey']) ? trim($_POST['apikey']) : (!empty($ipbl_sync_settings['apikey']) ? esc_attr($ipbl_sync_settings['apikey']) : ''))); ?>" name="apikey" id="apikey" <?php echo $disabled_field; ?> />
```

### 🔵 XSS — `init.php:1541` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -1541 +1541 @@
-			  <input type="password" size="40" value="<?php echo ((isset($_POST['apisecret']) ? trim($_POST['apisecret']) : (!empty($ipbl_sync_settings['apisecret']) ? esc_attr($ipbl_sync_settings['apisecret']) : ''))); ?>" name="apisecret" id="apisecret" <?php echo $disabled_field; ?> /> 
+			  // FIX: esc_html( $_POST['apisecret'] )   /* or esc_attr / wp_kses_post depending on context */
+			  <input type="password" size="40" value="<?php echo ((isset($_POST['apisecret']) ? trim($_POST['apisecret']) : (!empty($ipbl_sync_settings['apisecret']) ? esc_attr($ipbl_sync_settings['apisecret']) : ''))); ?>" name="apisecret" id="apisecret" <?php echo $disabled_field; ?> />
```

### 🔵 XSS — `init.php:1549` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -1549 +1549 @@
+				// FIX: esc_html( $_POST['ipbl_sync_frequency'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="text" size="10" value="<?php echo((isset($_POST['ipbl_sync_frequency']) ? trim($_POST['ipbl_sync_frequency']) : (!empty($ipbl_sync_settings['ipbl_sync_frequency']) ? esc_attr($ipbl_sync_settings['ipbl_sync_frequency']) : ''))); ?>" name="ipbl_sync_frequency" id="ipbl_sync_frequency"  <?php echo $disabled_field; ?> />
```

### 🔵 XSS — `init.php:1557` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -1557 +1557 @@
+					// FIX: esc_html( $_POST['ipbl_sync_notify'] )   /* or esc_attr / wp_kses_post depending on context */
 					<option value="" <?php echo (isset($_POST['ipbl_sync_notify']) && empty($_POST['ipbl_sync_notify']) ? 'selected="selected"' : ''); ?> ><?php echo __('Never','ip-based-login'); ?></option>
```

### 🔵 XSS — `init.php:1558` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -1558 +1558 @@
+					// FIX: esc_html( $_POST['ipbl_sync_notify'] )   /* or esc_attr / wp_kses_post depending on context */
 					<option value="1" <?php echo (isset($_POST['ipbl_sync_notify']) && ($_POST['ipbl_sync_notify'] == 1) ? 'selected="selected"' : (!empty($ipbl_sync_settings['ipbl_sync_notify']) && $ipbl_sync_settings['ipbl_sync_notify'] == 1 ? 'selected="selected"' : '')); ?> ><?php echo __('Only when IPs list changed','ip-based-login'); ?></option>
```

### 🔵 XSS — `init.php:1559` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -1559 +1559 @@
+					// FIX: esc_html( $_POST['ipbl_sync_notify'] )   /* or esc_attr / wp_kses_post depending on context */
 					<option value="2" <?php echo (isset($_POST['ipbl_sync_notify']) && ($_POST['ipbl_sync_notify'] == 2) ? 'selected="selected"' : (!empty($ipbl_sync_settings['ipbl_sync_notify']) && $ipbl_sync_settings['ipbl_sync_notify'] == 2 ? 'selected="selected"' : '')); ?> ><?php echo __('Always','ip-based-login'); ?></option>
```

### 🔵 XSS — `init.php:1566` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -1566 +1566 @@
+			  // FIX: esc_html( $_POST['ipbl_sync_notify_email'] )   /* or esc_attr / wp_kses_post depending on context */
 			  <input type="text" size="25" value="<?php echo ((isset($_POST['ipbl_sync_notify_email']) ? trim($_POST['ipbl_sync_notify_email']) : (!empty($ipbl_sync_settings['ipbl_sync_notify_email']) ? esc_attr($ipbl_sync_settings['ipbl_sync_notify_email']) : ''))) ?>" name="ipbl_sync_notify_email" id="ipbl_sync_notify_email" <?php echo $disabled_field; ?> />  <br /><?php echo __('Default admin email','ip-based-login'); ?> : <?php echo get_option('admin_email'); ?><br />
```

### 🔵 XSS — `init.php:1578` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -1578 +1578 @@
+		// FIX: esc_html( $ipbl_sync_settings['apikey'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input name="ipbl_central_but" id="ipbl_central_but" class="button button-primary" value="<?php echo __('Sync IPs from a Central Server','ip-based-login'); ?>" type="button" onclick="ipbl_show_sync_settings();" style="display:<?php echo (empty($ipbl_sync_settings['apikey']) || !empty($_POST['apikey']) ? 'block' : 'none') ?>" /></h2>
```

### 🔵 XSS — `init.php:1636` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -1636 +1636 @@
+			  // FIX: esc_html( $_POST['add_iprange'] )   /* or esc_attr / wp_kses_post depending on context */
 			  <input type="checkbox" <?php if(!isset($_POST['add_iprange']) || ipbl_is_checked('status')) echo 'checked="checked"'; ?> name="status" id="status_checkbox" /> <?php echo __('Select the checkbox to set this range as active','ip-based-login'); ?> <br />
```

### 🔶 FILE_UPLOAD — `init.php:210` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in ipbl_debug_log (reach=FRONTEND) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `init.php:411` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in triger_login - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `init.php:412` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in triger_login - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `init.php:1007` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -1007 +1007 @@
+// FIX: wp_http_validate_url( $resp ) + host allowlist before the request
 $resp = wp_remote_post(IPBL_CENTRAL_SERVER_URL, $curl_args);
```

### ⚫ XSS — `init.php:1606` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -1606 +1606 @@
+						// FIX: esc_html( $_POST['username'] )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<input type="text" size="25" value="'.((isset($_POST['username']) ? trim(esc_attr($_POST['username'])) : '')).'" name="username" id="username" />';
```

### ⚫ XSS — `init.php:1618` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -1618 +1618 @@
-			  <input type="text" size="25" value="<?php echo((isset($_POST['start_ip']) ? trim(esc_attr($_POST['start_ip'])) : '')); ?>" name="start_ip" id="start_ip" /> 
+			  // FIX: esc_html( $_POST['start_ip'] )   /* or esc_attr / wp_kses_post depending on context */
+			  <input type="text" size="25" value="<?php echo((isset($_POST['start_ip']) ? trim(esc_attr($_POST['start_ip'])) : '')); ?>" name="start_ip" id="start_ip" />
```

### ⚫ XSS — `init.php:1628` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -1628 +1628 @@
-			  <input type="text" size="25" value="<?php echo((isset($_POST['end_ip']) ? trim(esc_attr($_POST['end_ip'])) : '')); ?>" name="end_ip" id="end_ip" /> 
+			  // FIX: esc_html( $_POST['end_ip'] )   /* or esc_attr / wp_kses_post depending on context */
+			  <input type="text" size="25" value="<?php echo((isset($_POST['end_ip']) ? trim(esc_attr($_POST['end_ip'])) : '')); ?>" name="end_ip" id="end_ip" />
```

### ⚫ XSS — `init.php:1642` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -1642 +1642 @@
+			  // FIX: esc_html( $_POST['redirect_to'] )   /* or esc_attr / wp_kses_post depending on context */
 			  <input type="text" size="25" value="<?php echo ((isset($_POST['redirect_to']) ? trim(esc_url($_POST['redirect_to'])) : '')) ?>" name="redirect_to" id="redirect_to" <?php echo $disabled_field; ?> />  <?php echo $disabled_exp.'<br />'; ?> <?php echo __('Enter a link where the user should be redirected after login','ip-based-login'); ?> <br />
```

### ⚫ XSS — `init.php:1648` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -1648 +1648 @@
+			  // FIX: esc_html( $_POST['usage'] )   /* or esc_attr / wp_kses_post depending on context */
 			  <input type="number" size="25" value="<?php echo ((isset($_POST['usage']) ? trim(esc_attr($_POST['usage'])) : '')) ?>" name="usage" id="usage" <?php echo $disabled_field; ?> /> <?php echo $disabled_exp.'<br />'; ?> <?php echo __('Enter the number of logins after which this range will expire','ip-based-login'); ?> <br /><?php echo __('Default: 0 means unlimited','ip-based-login'); ?> <br />
```

---

```
======================================
Round Summary

Target:          ip-based-login
Version:         2.4.5
Finding:         path_traversal via file_put_contents
Status:          likely_true_positive_dataflow
Candidates:      17  FalsePositives(x-verified): 6
Root Cause:      file_put_contents($debug_file, '['.date('r').'] '.$log."\n", FILE_APPEND);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

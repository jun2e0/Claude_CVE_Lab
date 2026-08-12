# Vulnerability Scan Report — `geoip-detect` v5.6.4

- Generated: 2026-08-12 04:12:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f15c3b90d105f20765ea16a317a5fed96e5bbd885acd7e37ded98c32c9fc1f2d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 6 |
| ⚫ likely_false_positive | 13 |

## Findings (candidates / confirmed)

### 🟠 XSS — `views/plugin_page.php:126` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches printf with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/views/plugin_page.php
+++ b/views/plugin_page.php
@@ -126 +126 @@
+			// FIX: esc_html( $_SERVER['HTTP_X_FORWARDED_FOR'] )   /* or esc_attr / wp_kses_post depending on context */
 			<?php printf(__('(With Proxy: %s - Without Proxy: %s)', 'geoip-detect'), $_SERVER['HTTP_X_FORWARDED_FOR'], $_SERVER['REMOTE_ADDR']); ?><br />
```

### 🔶 XSS — `views/client-ip.php:50` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=geoip-detect-has_reverse_proxy)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/client-ip.php:54` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=geoip-detect-trusted_proxy_ips)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/client-ip.php:58` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=geoip-detect-dynamic_reverse_proxies)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `api.php:270` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=geoip_detect_external_ip, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `data-sources/auto.php:205` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=geoip-detect-auto_downloaded_file, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `upgrade-plugin.php:116` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=geoip-detect-plugin_version, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `views/client-ip.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/client-ip.php
+++ b/views/client-ip.php
@@ -42 +42 @@
+		// FIX: esc_html( $_SERVER["HTTP_X_FORWARDED_FOR"] )   /* or esc_attr / wp_kses_post depending on context */
 		HTTP_X_FORWARDED_FOR: <b><?php echo isset($_SERVER["HTTP_X_FORWARDED_FOR"]) ? esc_html($_SERVER["HTTP_X_FORWARDED_FOR"]) : __('(unset)', 'geoip-detect'); ?></b><br>
```

### ⚫ XSS — `views/lookup.php:88` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/lookup.php
+++ b/views/lookup.php
@@ -88 +88 @@
+		// FIX: esc_html( $_REQUEST['ip'] )   /* or esc_attr / wp_kses_post depending on context */
 		<?php esc_html_e('IP', 'geoip-detect')?>: <input type="text" placeholder="<?php esc_html_e('Enter an IP (v4 or v6)', 'geoip-detect')?>" name="ip" value="<?php echo isset($_REQUEST['ip']) ? esc_attr($ip) : esc_attr(geoip_detect2_get_client_ip()); ?>" /><br />
```

### ⚫ XSS — `views/lookup.php:91` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/lookup.php
+++ b/views/lookup.php
@@ -91 +91 @@
+				// FIX: esc_html( $_POST['locales'] )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="" <?php if (empty($_POST['locales'])) echo 'selected="selected"'?>><?php esc_html_e('Default (Current site language, English otherwise)', 'geoip-detect')?></option>
```

### ⚫ XSS — `views/lookup.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/lookup.php
+++ b/views/lookup.php
@@ -92 +92 @@
+				// FIX: esc_html( $_POST['locales'] )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="en" <?php if (!empty($_POST['locales']) && $_POST['locales'] == 'en') echo 'selected="selected"'?>><?php esc_html_e('English only', 'geoip-detect')?></option>
```

### ⚫ XSS — `views/lookup.php:93` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/lookup.php
+++ b/views/lookup.php
@@ -93 +93 @@
+				// FIX: esc_html( $_POST['locales'] )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="fr,en" <?php if (!empty($_POST['locales']) && $_POST['locales'] == 'fr,en') echo 'selected="selected"'?>><?php esc_html_e('French, English otherwise', 'geoip-detect')?></option>
```

### ⚫ XSS — `views/lookup.php:98` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/lookup.php
+++ b/views/lookup.php
@@ -98 +98 @@
+				// FIX: esc_html( $_POST['syntax'] )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="php" <?php if (empty($_POST['syntax']) || $_POST['syntax'] === 'php') echo 'selected="selected"'?>><?php esc_html_e('PHP Syntax') ?></option>
```

### ⚫ XSS — `views/lookup.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/lookup.php
+++ b/views/lookup.php
@@ -99 +99 @@
+				// FIX: esc_html( $_POST['syntax'] )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="shortcode" <?php if (!empty($_POST['syntax']) && $_POST['syntax'] === 'shortcode') echo 'selected="selected"'?>><?php esc_html_e('Shortcode Syntax') ?></option>
```

### ⚫ XSS — `views/lookup.php:100` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/lookup.php
+++ b/views/lookup.php
@@ -100 +100 @@
+				// FIX: esc_html( $_POST['syntax'] )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="js" <?php if (!empty($_POST['syntax']) && $_POST['syntax'] === 'js') echo 'selected="selected"'?>><?php esc_html_e('JS Syntax') ?></option>
```

### ⚫ XSS — `views/lookup.php:103` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/lookup.php
+++ b/views/lookup.php
@@ -103 +103 @@
+		// FIX: esc_html( $_POST['skip_cache'] )   /* or esc_attr / wp_kses_post depending on context */
 		<label><input type="checkbox" name="skip_cache" value="1" <?php if (!empty($_POST['skip_cache'])) echo 'checked="checked"'?>/><?php esc_html_e('Skip cache', 'geoip-detect')?></label><br />
```

### ⚫ XSS — `views/lookup.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/lookup.php
+++ b/views/lookup.php
@@ -104 +104 @@
+		// FIX: esc_html( $_POST['skip_local_cache'] )   /* or esc_attr / wp_kses_post depending on context */
 		<label><input type="checkbox" name="skip_local_cache" value="1" <?php if (!empty($_POST['skip_local_cache'])) echo 'checked="checked"'?>/><?php esc_html_e('Skip local cache (only works for <code>geoip_detect2_get_info_from_current_ip</code>)', 'geoip-detect')?></label><br />
```

### ⚫ XSS — `views/options.php:114` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/options.php
+++ b/views/options.php
@@ -114 +114 @@
+			// FIX: esc_html( $_SERVER['HTTP_X_FORWARDED_FOR'] )   /* or esc_attr / wp_kses_post depending on context */
 			<?php printf(__('(With Proxy: %s - Without Proxy: %s - Client IP with current configuration: %s)', 'geoip-detect'), esc_html($_SERVER['HTTP_X_FORWARDED_FOR']), isset($_SERVER['REMOTE_ADDR']) ? esc_html($_SERVER['REMOTE_ADDR']) :'', geoip_detect2_get_client_ip()); ?><br />
```

### ⚫ XSS — `views/plugin_page.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/plugin_page.php
+++ b/views/plugin_page.php
@@ -50 +50 @@
+		// FIX: esc_html( $_REQUEST['ip'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="text" placeholder="Enter an IP (v4 or v6)" name="ip" value="<?php echo isset($_REQUEST['ip']) ? esc_attr($_REQUEST['ip']) : esc_attr(geoip_detect2_get_client_ip()); ?>" />
```

### ⚫ XSS — `views/plugin_page.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/plugin_page.php
+++ b/views/plugin_page.php
@@ -56 +56 @@
+		// FIX: esc_html( $record )   /* or esc_attr / wp_kses_post depending on context */
 		<?php printf(__('The function %s returns an object:', 'geoip-detect'), "<code>\$record = geoip_detect2_get_info_from_ip('" . esc_html($_POST['ip']) . "')</code>"); ?>
```

---

```
======================================
Round Summary

Target:          geoip-detect
Version:         5.6.4
Finding:         xss via printf
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 13
Root Cause:      <?php printf(__('(With Proxy: %s - Without Proxy: %s)', 'geoip-detect'), $_SERVE
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

# Vulnerability Scan Report — `wpematico` v2.9.3

- Generated: 2026-12-09 16:29:30Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `da1dfa96d68fa7c1a16e8ee853ebb6a744485fb572b00ff15baff3da2d68752d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔶 axis_review | 10 |
| 🟢 likely_true_positive_dataflow | 7 |
| 🔵 inconclusive_authgated | 4 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 66 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/debug_page.php:1549` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/debug_page.php
+++ b/includes/debug_page.php
@@ -1549 +1549 @@
+// FIX: esc_html( $_SERVER['SERVER_SOFTWARE'] )   /* or esc_attr / wp_kses_post depending on context */
 echo '<mark class="error">' . sprintf(__('Some users have reported problems with %s.', 'wpematico'), $_SERVER['SERVER_SOFTWARE']) . '</mark>';
```

### 🟡 SSRF — `includes/lib/welcome.php:814` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/lib/welcome.php
+++ b/includes/lib/welcome.php
@@ -814 +814 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response		 = wp_remote_post($this->api_url_subscription, array(
```

### 🟢 OPTIONS_WRITE — `includes/lib/licenses_handlers.php:105` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $status); second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/lib/licenses_handlers.php
+++ b/includes/lib/licenses_handlers.php
@@ -105 +105 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'wpematico_license_status', $keys);
```

### 🟢 OPTIONS_WRITE — `includes/lib/licenses_handlers.php:128` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $expires); second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/lib/licenses_handlers.php
+++ b/includes/lib/licenses_handlers.php
@@ -128 +128 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('wpematico_license_expires', $dates);
```

### 🟢 OPTIONS_WRITE — `includes/lib/licenses_handlers.php:405` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $posted); second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/lib/licenses_handlers.php
+++ b/includes/lib/licenses_handlers.php
@@ -405 +405 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('wpematico_license_keys', $keys);
```

### 🟢 OPTIONS_WRITE — `includes/lib/licenses_handlers.php:410` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $posted); second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/lib/licenses_handlers.php
+++ b/includes/lib/licenses_handlers.php
@@ -410 +410 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('wpematico_license_keys', $keys);
```

### 🟢 RCE — `includes/wpematico_functions.php:2042` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $args)]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/includes/wpematico_functions.php
+++ b/includes/wpematico_functions.php
@@ -2042 +2042 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $args ) + allowlist
 extract($args);
```

### 🟢 SSRF — `includes/wpematico_functions.php:2886` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/wpematico_functions.php
+++ b/includes/wpematico_functions.php
@@ -2886 +2886 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request($url, $args);
```

### 🟢 XXE — `includes/xml-importer.php:450` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `simplexml_load`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XXE candidate via dataflow [interprocedural (param $campaign_data)]: taint reaches simplexml_load

**Suggested fix (diff):**

```diff
--- a/includes/xml-importer.php
+++ b/includes/xml-importer.php
@@ -450 +450 @@
+// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 $xml = @simplexml_load_string( $data_xml, 'SimpleXMLElement', LIBXML_NOCDATA  );
```

### 🔵 XSS — `includes/campaign_edit.php:196` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/campaign_edit.php
+++ b/includes/campaign_edit.php
@@ -196 +196 @@
+		// FIX: esc_html( $_POST['campaign_ID'] )   /* or esc_attr / wp_kses_post depending on context */
 		if(!isset($_POST['campaign_ID'])) die('ERROR: ID no encontrado.');
```

### 🔵 XSS — `includes/debug_page.php:3730` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 3 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/debug_page.php
+++ b/includes/debug_page.php
@@ -3730 +3730 @@
+	// FIX: esc_html( $_POST['wpematico-sysinfo'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo wp_strip_all_tags($_POST['wpematico-sysinfo']);
```

### 🔵 OPTIONS_WRITE — `includes/settings/page.php:44` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/settings/page.php
+++ b/includes/settings/page.php
@@ -44 +44 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				$updateOption = update_option('wpematico_lastlog_disabled', $value);
```

### 🔵 LFI — `includes/wpematico_functions.php:3066` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/wpematico_functions.php
+++ b/includes/wpematico_functions.php
@@ -3066 +3066 @@
+			// FIX: use an allowlist; validate_file($settings) and restrict to a known base dir
 			$settings = file_get_contents($upload['tmp_name']);
```

### 🔶 PHP_OBJECT_INJECTION — `includes/lib/welcome.php:826` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=wpematico_subscription_email_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/notification_traslate.php:141` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wpematico_i18n_notif_obj_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/plugin_functions.php:431` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=lastrun, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/plugin_functions.php:436` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=cronnextrun, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/plugin_functions.php:440` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=activated, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/wpematico_functions.php:1411` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=postscount, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/wpematico_functions.php:1413` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=cronnextrun, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/wpematico_functions.php:1415` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=lastrun, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/wpematico_functions.php:1420` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=activated, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-tour-helper.php:374` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax is [ANY-LOGGED-IN? | HIGH] with guard=wpematico-tour and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/campaigns_list.php:1504` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches print_r, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/campaigns_list.php
+++ b/includes/campaigns_list.php
@@ -1504 +1504 @@
+				// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 				wp_die('No verify nonce' /* .print_r($_POST,1) */);
```

### ⚫ XSS — `includes/campaign_preview_item.php:355` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/campaign_preview_item.php
+++ b/includes/campaign_preview_item.php
@@ -355 +355 @@
+						// FIX: esc_html( $_REQUEST['return_url'] )   /* or esc_attr / wp_kses_post depending on context */
 						<a href="<?php echo esc_url($_REQUEST['return_url']); ?>" class="button">Back</a>
```

### ⚫ XSS — `includes/tools_page.php:470` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/tools_page.php
+++ b/includes/tools_page.php
@@ -470 +470 @@
+								// FIX: esc_html( $keep )   /* or esc_attr / wp_kses_post depending on context */
 								echo '<input type="hidden" name="' . esc_attr($keep) . '" value="' . esc_attr(sanitize_text_field(wp_unslash($_GET[$keep]))) . '" />';
```

---

```
======================================
Round Summary

Target:          wpematico
Version:         2.9.3
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      23  FalsePositives(x-verified): 3
Root Cause:      echo '<mark class="error">' . sprintf(__('Some users have reported problems with
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

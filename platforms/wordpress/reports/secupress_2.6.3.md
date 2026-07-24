# Vulnerability Scan Report — `secupress` v2.6.3

- Generated: 2026-07-24 08:30:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c0dbe976fc26dc64010eccd4651c08dec26c3834878e7964804e3173863ea75b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 7 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🟠 XSS — `free/functions/common.php:2340` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/free/functions/common.php
+++ b/free/functions/common.php
@@ -2340 +2340 @@
+		// FIX: esc_html( $_GET['e'] )   /* or esc_attr / wp_kses_post depending on context */
 		die( md5( trim( $_GET['e'] ) ) );
```

### 🟢 XSS — `free/classes/settings/class-secupress-settings-modules.php:559` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/free/classes/settings/class-secupress-settings-modules.php
+++ b/free/classes/settings/class-secupress-settings-modules.php
@@ -559 +559 @@
+// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 echo '<p>' . sprintf( __( 'Last %1$s/%2$s disallowed IPs:', 'secupress' ), number_format_i18n( $limit ), $count_ips ) . '</p>' . "\n";
```

### 🟢 XSS — `free/classes/settings/class-secupress-settings-modules.php:589` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/free/classes/settings/class-secupress-settings-modules.php
+++ b/free/classes/settings/class-secupress-settings-modules.php
@@ -589 +589 @@
+// FIX: esc_html( $ban_ips )   /* or esc_attr / wp_kses_post depending on context */
 echo '<span class="spinner secupress-inline-spinner' . ( $ban_ips || $is_search ? ' hide-if-no-js' : ' hidden' ) . '"></span>';
```

### 🟢 XSS — `free/classes/settings/class-secupress-settings-modules.php:656` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/free/classes/settings/class-secupress-settings-modules.php
+++ b/free/classes/settings/class-secupress-settings-modules.php
@@ -656 +656 @@
+// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 echo '<p>' . sprintf( __( 'Last %1$s/%2$s allowed IPs:', 'secupress' ), number_format_i18n( $limit ), $count_ips ) . '</p>' . "\n";
```

### 🟢 XSS — `free/classes/settings/class-secupress-settings-modules.php:684` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/free/classes/settings/class-secupress-settings-modules.php
+++ b/free/classes/settings/class-secupress-settings-modules.php
@@ -684 +684 @@
+// FIX: esc_html( $ban_ips )   /* or esc_attr / wp_kses_post depending on context */
 echo '<span class="spinner secupress-inline-spinner' . ( $ban_ips || $is_search ? ' hide-if-no-js' : ' hidden' ) . '"></span>';
```

### 🟢 LFI — `free/functions/common.php:131` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $class_name_part)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/free/functions/common.php
+++ b/free/functions/common.php
@@ -131 +131 @@
+// FIX: use an allowlist; validate_file($path) and restrict to a known base dir
 require_once( $path );
```

### 🟢 SQLI — `free/functions/common.php:2673` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $field/$value)]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/free/functions/common.php
+++ b/free/functions/common.php
@@ -2673 +2673 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $user )   /* never interpolate raw */
 $user = $wpdb->get_row( $sql );
```

### 🟢 SSRF — `free/modules/welcome/callbacks.php:287` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $new_values)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/free/modules/welcome/callbacks.php
+++ b/free/modules/welcome/callbacks.php
@@ -287 +287 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url, [ 'timeout' => 10, 'headers' => $headers ] );
```

### 🔵 XSS — `free/classes/admin/class-secupress-admin-notices.php:358` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/free/classes/admin/class-secupress-admin-notices.php
+++ b/free/classes/admin/class-secupress-admin-notices.php
@@ -358 +358 @@
+							// FIX: esc_html( $error_class )   /* or esc_attr / wp_kses_post depending on context */
 							<div class="secupress-notice notice <?php echo $error_class . $lab_class; ?> secupress-is-dismissible" data-id="<?php echo $notice_id; ?>">
```

### 🟣 BROKEN_ACCESS_CONTROL — `free/admin/ajax-post-callbacks.php:932` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss-sp-pointer`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax secupress_dismiss_pointer_admin_post_cb() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `free/classes/common/class-secupress-logs-list.php:309` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/free/classes/common/class-secupress-logs-list.php
+++ b/free/classes/common/class-secupress-logs-list.php
@@ -309 +309 @@
+				// FIX: esc_html( $close_href )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="close" href="<?php echo esc_url( $close_href ); ?>">
```

### ⚫ XSS — `free/classes/settings/class-secupress-settings-modules.php:543` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/free/classes/settings/class-secupress-settings-modules.php
+++ b/free/classes/settings/class-secupress-settings-modules.php
@@ -543 +543 @@
+			// FIX: esc_html( $search_val )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="search" id="secupress-search-banned-ip" name="secupress-search-banned-ip" value="' . esc_attr( wp_unslash( $search_val ) ) . '"/> ';
```

### ⚫ XSS — `free/classes/settings/class-secupress-settings-modules.php:546` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/free/classes/settings/class-secupress-settings-modules.php
+++ b/free/classes/settings/class-secupress-settings-modules.php
@@ -546 +546 @@
+			// FIX: esc_html( $search_val )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<a class="secupress-button secupress-button-secondary' . ( $search_val ? '' : ' hidden' ) . '" href="' . esc_url( $page_url ) . '" ">' . __( 'Cancel search', 'secupress' ) . '</a> ';
```

### ⚫ XSS — `free/classes/settings/class-secupress-settings-modules.php:640` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/free/classes/settings/class-secupress-settings-modules.php
+++ b/free/classes/settings/class-secupress-settings-modules.php
@@ -640 +640 @@
+			// FIX: esc_html( $search_val )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="search" id="secupress-search-whitelist-ip" name="secupress-search-whitelist-ip" value="' . esc_attr( wp_unslash( $search_val ) ) . '"/> ';
```

### ⚫ XSS — `free/classes/settings/class-secupress-settings-modules.php:643` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/free/classes/settings/class-secupress-settings-modules.php
+++ b/free/classes/settings/class-secupress-settings-modules.php
@@ -643 +643 @@
+			// FIX: esc_html( $search_val )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<a class="secupress-button secupress-button-secondary' . ( $search_val ? '' : ' hidden' ) . '" href="' . esc_url( $page_url ) . '" data-loading-i18n="' . esc_attr__( 'Reset in progress&hellip;', 'secupress' ) . '" data-original-i18n="' . esc_attr__( 'Reset', 'secupress' ) . '">' . __( 'Cancel search', 'secupress' ) . '</a> ';
```

### ⚫ HEADER_INJECTION — `free/functions/formatting.php:322` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/free/functions/formatting.php
+++ b/free/functions/formatting.php
@@ -322 +322 @@
+		// FIX: strip CR/LF and sanitize before header( $_REQUEST['wp_lang'] )
 		setcookie( 'wp_lang', sanitize_text_field( $_REQUEST['wp_lang'] ), 0, COOKIEPATH, COOKIE_DOMAIN, $secure, true );
```

### ⚫ XSS — `free/modules/antispam/plugins/antiphishing.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/free/modules/antispam/plugins/antiphishing.php
+++ b/free/modules/antispam/plugins/antiphishing.php
@@ -29 +29 @@
+					// FIX: esc_html( $digit )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="number" maxlength="9" name="antiphishingcode" value="<?php echo esc_attr( $digit ); ?>">
```

### ⚫ XSS — `free/modules/plugins-themes/tools.php:551` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/free/modules/plugins-themes/tools.php
+++ b/free/modules/plugins-themes/tools.php
@@ -551 +551 @@
+			// FIX: esc_html( $status )   /* or esc_attr / wp_kses_post depending on context */
 			<button class="button button-secondary" name="action" value="clear_<?php echo esc_attr( $status ); ?>"><?php echo esc_html( $label ); ?></button>
```

---

```
======================================
Round Summary

Target:          secupress
Version:         2.6.3
Finding:         xss via die/exit
Status:          likely_true_positive
Candidates:      10  FalsePositives(x-verified): 8
Root Cause:      die( md5( trim( $_GET['e'] ) ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

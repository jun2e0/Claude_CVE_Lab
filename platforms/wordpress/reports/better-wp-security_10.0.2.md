# Vulnerability Scan Report — `better-wp-security` v10.0.2

- Generated: 2026-07-23 00:32:09Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `2f31d71b90f25bec8b61bd334c25880aad042ce0cd0485b3eff19a251e99839b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 13 |

## Findings (candidates / confirmed)

### 🟠 XSS — `core/modules/security-check-pro/utility.php:83` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/modules/security-check-pro/utility.php
+++ b/core/modules/security-check-pro/utility.php
@@ -83 +83 @@
+		// FIX: esc_html( $_POST['expect'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<response>{$_POST['expect']}:" . ( empty( $ip_header['name'] ) ? 'false' : 'true' ) . ':' . ( $ssl_supported ? 'true' : 'false' ) . '</response>';
```

### 🟠 RCE — `core/modules/two-factor/class-itsec-two-factor-interstitial.php:129` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/core/modules/two-factor/class-itsec-two-factor-interstitial.php
+++ b/core/modules/two-factor/class-itsec-two-factor-interstitial.php
@@ -129 +129 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $provider ) + allowlist
 			$provider = call_user_func( array( $provider, 'get_instance' ) );
```

### 🟢 LFI — `core/admin-pages/init.php:248` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/core/admin-pages/init.php
+++ b/core/admin-pages/init.php
@@ -248 +248 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 require_once( $file );
```

### 🟢 DESERIALIZE — `core/lib/debug.php:27` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $data)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/core/lib/debug.php
+++ b/core/lib/debug.php
@@ -27 +27 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = unserialize( serialize( $data ) );
```

### 🟢 DESERIALIZE — `core/modules/file-change/lib/package-theme.php:122` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $serialized)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/core/modules/file-change/lib/package-theme.php
+++ b/core/modules/file-change/lib/package-theme.php
@@ -122 +122 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = unserialize( $serialized );
```

### 🟢 OPEN_REDIRECT — `core/modules/hide-backend/class-itsec-hide-backend.php:269` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/core/modules/hide-backend/class-itsec-hide-backend.php
+++ b/core/modules/hide-backend/class-itsec-hide-backend.php
@@ -269 +269 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 wp_redirect( $url );
```

### 🟣 BROKEN_ACCESS_CONTROL — `core/admin-pages/init.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:itsec-set-user-setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_user_setting() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `vendor-prod/patchstack/firewall/src/Request.php:98` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/vendor-prod/patchstack/firewall/src/Request.php
+++ b/vendor-prod/patchstack/firewall/src/Request.php
@@ -98 +98 @@
+                // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
                 $data = @file_get_contents( 'php://input' );
```

### ⚫ XSS — `core/admin-pages/page-debug.php:191` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin-pages/page-debug.php
+++ b/core/admin-pages/page-debug.php
@@ -191 +191 @@
+							// FIX: esc_html( $module )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="<?php echo esc_attr( $module ); ?>"><?php echo esc_html( $module ); ?></option>
```

### ⚫ XSS — `core/lib/class-itsec-lib-login-interstitial.php:374` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/lib/class-itsec-lib-login-interstitial.php
+++ b/core/lib/class-itsec-lib-login-interstitial.php
@@ -374 +374 @@
+			// FIX: esc_html( $_REQUEST[ self::SHOW_AFTER_LOGIN ] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="' . esc_attr( self::SHOW_AFTER_LOGIN ) . '" value="' . esc_attr( $_REQUEST[ self::SHOW_AFTER_LOGIN ] ) . '">';
```

### ⚫ XSS — `core/lib/class-itsec-lib-login-interstitial.php:674` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/lib/class-itsec-lib-login-interstitial.php
+++ b/core/lib/class-itsec-lib-login-interstitial.php
@@ -674 +674 @@
+		// FIX: esc_html( $action )   /* or esc_attr / wp_kses_post depending on context */
 		<form name="itsec-<?php echo esc_attr( $action ); ?>" id="itsec-<?php echo esc_attr( $action ); ?>"
```

### ⚫ XSS — `core/lib/class-itsec-lib-login-interstitial.php:679` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/lib/class-itsec-lib-login-interstitial.php
+++ b/core/lib/class-itsec-lib-login-interstitial.php
@@ -679 +679 @@
+			// FIX: esc_html( $action )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="action" value="<?php echo esc_attr( "itsec-{$action}" ); ?>">
```

### ⚫ XSS — `core/lib/class-itsec-lib-login-interstitial.php:682` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/lib/class-itsec-lib-login-interstitial.php
+++ b/core/lib/class-itsec-lib-login-interstitial.php
@@ -682 +682 @@
+			// FIX: esc_html( $session )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="<?php echo esc_attr( self::R_TOKEN ) ?>" value="<?php echo esc_attr( $session->get_signature() ); ?>">
```

### ⚫ XSS — `core/lib/class-itsec-lib-login-interstitial.php:683` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/lib/class-itsec-lib-login-interstitial.php
+++ b/core/lib/class-itsec-lib-login-interstitial.php
@@ -683 +683 @@
+			// FIX: esc_html( $session )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="<?php echo esc_attr( self::R_SESSION ) ?>" value="<?php echo esc_attr( $session->get_id() ); ?>">
```

### ⚫ XSS — `core/lib/class-itsec-wp-list-table.php:330` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/lib/class-itsec-wp-list-table.php
+++ b/core/lib/class-itsec-wp-list-table.php
@@ -330 +330 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `core/lib/class-itsec-wp-list-table.php:332` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/lib/class-itsec-wp-list-table.php
+++ b/core/lib/class-itsec-wp-list-table.php
@@ -332 +332 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />';
```

### ⚫ XSS — `core/lib/class-itsec-wp-list-table.php:334` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/lib/class-itsec-wp-list-table.php
+++ b/core/lib/class-itsec-wp-list-table.php
@@ -334 +334 @@
+			// FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="post_mime_type" value="' . esc_attr( $_REQUEST['post_mime_type'] ) . '" />';
```

### ⚫ XSS — `core/lib/class-itsec-wp-list-table.php:336` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/lib/class-itsec-wp-list-table.php
+++ b/core/lib/class-itsec-wp-list-table.php
@@ -336 +336 @@
+			// FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="detached" value="' . esc_attr( $_REQUEST['detached'] ) . '" />';
```

### ⚫ XSS — `core/modules/two-factor/class-itsec-two-factor.php:193` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/modules/two-factor/class-itsec-two-factor.php
+++ b/core/modules/two-factor/class-itsec-two-factor.php
@@ -193 +193 @@
+							   // FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 							   value="<?php echo esc_attr( $class ); ?>" <?php checked( in_array( $class, $enabled_providers ) ); ?> />
```

### ⚫ XSS — `core/modules/two-factor/class-itsec-two-factor.php:205` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/modules/two-factor/class-itsec-two-factor.php
+++ b/core/modules/two-factor/class-itsec-two-factor.php
@@ -205 +205 @@
+							   // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 							   id="<?php echo esc_attr( $this->_provider_user_meta_key . '-' . $class ); ?>" <?php checked( $class, $primary_provider ); ?> />
```

---

```
======================================
Round Summary

Target:          better-wp-security
Version:         10.0.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 13
Root Cause:      echo "<response>{$_POST['expect']}:" . ( empty( $ip_header['name'] ) ? 'false' :
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

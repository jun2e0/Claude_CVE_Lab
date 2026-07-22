# Vulnerability Scan Report — `login-with-ajax` v4.5.1

- Generated: 2026-07-22 08:57:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `061da0deb3f6a8fd053901d7445fa78d2aca35af4b94f258a1e123ddb588398b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🔵 inconclusive_authgated | 3 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟠 XSS — `login-with-ajax.php:264` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/login-with-ajax.php
+++ b/login-with-ajax.php
@@ -264 +264 @@
+				// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 				echo self::json_encode( $response );
```

### 🟡 XSS — `2FA/2FA-method.php:249` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/2FA/2FA-method.php
+++ b/2FA/2FA-method.php
@@ -249 +249 @@
+// FIX: esc_html( $k )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="hidden" name="'.$k.'" value="'.esc_attr($v).'">';
```

### 🟢 XSS — `login-with-ajax-widget.php:35` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $instance)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/login-with-ajax-widget.php
+++ b/login-with-ajax-widget.php
@@ -35 +35 @@
+// FIX: esc_html( $instance['title'] )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters('widget_title',$instance['title'], $instance, $this->id_base);
```

### 🟢 XSS — `login-with-ajax-widget.php:44` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $instance)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/login-with-ajax-widget.php
+++ b/login-with-ajax-widget.php
@@ -44 +44 @@
+// FIX: esc_html( $current_user )   /* or esc_attr / wp_kses_post depending on context */
 echo str_replace('%username%', \LoginWithAjax::$current_user->display_name, $instance['title_loggedin']);
```

### 🟢 XSS — `passkeys/passkeys-account.php:77` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/passkeys/passkeys-account.php
+++ b/passkeys/passkeys-account.php
@@ -77 +77 @@
+// FIX: esc_html( $passkeys )   /* or esc_attr / wp_kses_post depending on context */
 <li class="no-passkeys <?php if( count($passkeys) > 1 ) echo 'hidden'; ?>">
```

### 🟢 SQLI — `passkeys/passkeys-server.php:119` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [second-order stored->read]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/passkeys/passkeys-server.php
+++ b/passkeys/passkeys-server.php
@@ -119 +119 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results('SELECT meta_value FROM '. $wpdb->usermeta . ' WHERE meta_key="lwa_passkey_id" AND meta_value="'. $userId .'"');
```

### 🔵 XSS — `admin/admin.php:188` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -188 +188 @@
+					// FIX: esc_html( $tab_link )   /* or esc_attr / wp_kses_post depending on context */
 					echo "<a href='$tab_link#$tab_key' id='lwa-menu-$tab_key' class='nav-tab $active_class'>$tab_name</a>";
```

### 🔵 XSS — `admin/notices/admin-notices.php:178` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/notices/admin-notices.php
+++ b/admin/notices/admin-notices.php
@@ -178 +178 @@
+		// FIX: esc_html( $_REQUEST['nonce'] )   /* or esc_attr / wp_kses_post depending on context */
 		if( empty($_REQUEST['nonce']) || !wp_verify_nonce($_REQUEST['nonce'], $_REQUEST['action'].$_REQUEST['notice'].get_current_user_id() ) ) die('Invalid Nonce');
```

### 🔵 XSS — `admin/notices/admin-notices.php:199` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/notices/admin-notices.php
+++ b/admin/notices/admin-notices.php
@@ -199 +199 @@
+		// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 		echo !empty($result) ? 'Thou art dismissed!' : 'Thou shall not pass!';
```

### ⚪ XSS — `2FA/2FA-totp.php:140` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/2FA/2FA-totp.php
+++ b/2FA/2FA-totp.php
@@ -140 +140 @@
+					// FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
 					<?php echo static::get_qr_code( $user, $secret ); ?>
```

### ⚪ XSS — `2FA/2FA-totp.php:143` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/2FA/2FA-totp.php
+++ b/2FA/2FA-totp.php
@@ -143 +143 @@
+					// FIX: esc_html( $secret )   /* or esc_attr / wp_kses_post depending on context */
 					<?php echo $secret; ?>
```

### ⚪ XSS — `2FA/2FA-totp.php:159` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/2FA/2FA-totp.php
+++ b/2FA/2FA-totp.php
@@ -159 +159 @@
+					// FIX: esc_html( $secret )   /* or esc_attr / wp_kses_post depending on context */
 					<input data-name="secret" type="hidden" value="<?php echo $secret; ?>" class="setup-verify-field">
```

## Cross-verified false positives

### ⚫ LFI — `passkeys/passkeys-server.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/passkeys/passkeys-server.php
+++ b/passkeys/passkeys-server.php
@@ -51 +51 @@
+			// FIX: use an allowlist; validate_file($post) and restrict to a known base dir
 			$post = trim(file_get_contents('php://input'));
```

### ⚫ XSS — `2FA/2FA.php:491` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/2FA/2FA.php
+++ b/2FA/2FA.php
@@ -491 +491 @@
+			// FIX: esc_html( $_REQUEST['log'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="log" value="<?php echo esc_attr($_REQUEST['log']); ?>">
```

### ⚫ XSS — `2FA/2FA.php:492` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/2FA/2FA.php
+++ b/2FA/2FA.php
@@ -492 +492 @@
+			// FIX: esc_html( $_REQUEST['pwd'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="pwd" value="<?php echo esc_attr($_REQUEST['pwd']); ?>">
```

### ⚫ XSS — `2FA/2FA.php:493` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/2FA/2FA.php
+++ b/2FA/2FA.php
@@ -493 +493 @@
+			// FIX: esc_html( $_REQUEST['rememberme'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="rememberme" value="<?php echo esc_attr($_REQUEST['rememberme']); ?>">
```

### ⚫ XSS — `admin/admin.php:210` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -210 +210 @@
+								// FIX: esc_html( $_REQUEST['lwa_tab'] )   /* or esc_attr / wp_kses_post depending on context */
 								<div class="lwa-menu-<?php echo esc_attr($_REQUEST['lwa_tab']) ?> lwa-menu-group">
```

### ⚫ XSS — `login-with-ajax.php:266` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/login-with-ajax.php
+++ b/login-with-ajax.php
@@ -266 +266 @@
+				// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 				echo self::json_encode( $return );
```

### ⚫ XSS — `login-with-ajax.php:269` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/login-with-ajax.php
+++ b/login-with-ajax.php
@@ -269 +269 @@
+			// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 			echo self::json_encode( $return ); // no action
```

---

```
======================================
Round Summary

Target:          login-with-ajax
Version:         4.5.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 7
Root Cause:      echo self::json_encode( $response );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

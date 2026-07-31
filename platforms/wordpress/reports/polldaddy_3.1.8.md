# Vulnerability Scan Report — `polldaddy` v3.1.8

- Generated: 2026-07-31 01:57:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9981c2bfdbfe34ac64cf6ddacf0488f97000d82c5cd3722d22d10407c360f701`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔵 inconclusive_authgated | 3 |
| ⚫ likely_false_positive | 22 |

> Knowledge base has 22 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `polldaddy.php:1593` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/polldaddy.php
+++ b/polldaddy.php
@@ -1593 +1593 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'polldaddy_api_key', $polldaddy_api_key );
```

### 🔵 OPTIONS_WRITE — `polldaddy.php:327` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/polldaddy.php
+++ b/polldaddy.php
@@ -327 +327 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'polldaddy_api_key', $polldaddy_api_key );
```

### 🔵 OPTIONS_WRITE — `polldaddy.php:4249` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/polldaddy.php
+++ b/polldaddy.php
@@ -4249 +4249 @@
+						// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 						update_option( 'pd-rating-exclude-post-ids', $exclude_post_ids );
```

### 🔵 OPTIONS_WRITE — `polldaddy.php:4269` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/polldaddy.php
+++ b/polldaddy.php
@@ -4269 +4269 @@
+						// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 						update_option( 'pd-rating-exclude-page-ids', $exclude_page_ids );
```

## Cross-verified false positives

### ⚫ XSS — `ajax.php:57` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ajax.php
+++ b/ajax.php
@@ -57 +57 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo urldecode( $response->upload_result ).'||'.$media_id;
```

### ⚫ LFI — `ajax.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ajax.php
+++ b/ajax.php
@@ -51 +51 @@
+// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 $data      = base64_encode( @file_get_contents( $file_path ) );
```

### ⚫ XSS — `ajax.php:116` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ajax.php
+++ b/ajax.php
@@ -116 +116 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 echo $response;
```

### ⚫ SSRF — `polldaddy-org.php:177` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/polldaddy-org.php
+++ b/polldaddy-org.php
@@ -177 +177 @@
+// FIX: wp_http_validate_url( $polldaddy_api_key ) + host allowlist before the request
 $polldaddy_api_key = wp_remote_post( polldaddy_api_url( '/key' ), array(
```

### ⚫ XSS — `polldaddy.php:4705` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/polldaddy.php
+++ b/polldaddy.php
@@ -4705 +4705 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo "<ul><li> API Key: " . get_option( 'polldaddy_api_key' ) . "</li>";
```

### ⚫ XSS — `partials/poll-edit-form.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/partials/poll-edit-form.php
+++ b/partials/poll-edit-form.php
@@ -31 +31 @@
+	// FIX: esc_html( $_GET['iframe'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" value="<?php echo isset( $_GET['iframe'] ) ? '1' : '0'; ?>" name="popup">
```

### ⚫ XSS — `partials/poll-edit-form.php:250` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/partials/poll-edit-form.php
+++ b/partials/poll-edit-form.php
@@ -250 +250 @@
+							// FIX: esc_html( $_GET['iframe'] )   /* or esc_attr / wp_kses_post depending on context */
 							<td class="answer-media-icons" <?php echo isset( $_GET['iframe'] ) ? 'style="width: 55px !important;"' : ''; ?>>
```

### ⚫ XSS — `partials/poll-edit-form.php:251` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/partials/poll-edit-form.php
+++ b/partials/poll-edit-form.php
@@ -251 +251 @@
+								// FIX: esc_html( $_GET['iframe'] )   /* or esc_attr / wp_kses_post depending on context */
 								<ul class="answer-media" <?php echo isset( $_GET['iframe'] ) ? 'style="min-width: 30px;"' : ''; ?>>
```

### ⚫ XSS — `partials/poll-edit-form.php:325` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/partials/poll-edit-form.php
+++ b/partials/poll-edit-form.php
@@ -325 +325 @@
+									// FIX: esc_html( $_GET['iframe'] )   /* or esc_attr / wp_kses_post depending on context */
 									<td class="answer-media-icons" <?php echo isset( $_GET['iframe'] ) ? 'style="width: 55px !important;"' : ''; ?>>
```

### ⚫ XSS — `partials/poll-edit-form.php:326` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/partials/poll-edit-form.php
+++ b/partials/poll-edit-form.php
@@ -326 +326 @@
+										// FIX: esc_html( $_GET['iframe'] )   /* or esc_attr / wp_kses_post depending on context */
 										<ul class="answer-media" <?php echo isset( $_GET['iframe'] ) ? 'style="min-width: 30px;"' : ''; ?>>
```

### ⚫ XSS — `partials/poll-edit-form.php:388` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/partials/poll-edit-form.php
+++ b/partials/poll-edit-form.php
@@ -388 +388 @@
+										// FIX: esc_html( $_GET['iframe'] )   /* or esc_attr / wp_kses_post depending on context */
 										<td class="answer-media-icons" <?php echo isset( $_GET['iframe'] ) ? 'style="width:55px !important;"' : ''; ?>>
```

### ⚫ XSS — `partials/poll-edit-form.php:389` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/partials/poll-edit-form.php
+++ b/partials/poll-edit-form.php
@@ -389 +389 @@
+											// FIX: esc_html( $_GET['iframe'] )   /* or esc_attr / wp_kses_post depending on context */
 											<ul class="answer-media" <?php echo isset( $_GET['iframe'] ) ? 'style="min-width: 30px;"' : ''; ?>>
```

### ⚫ SSRF — `polldaddy.php:278` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/polldaddy.php
+++ b/polldaddy.php
@@ -278 +278 @@
+			// FIX: wp_http_validate_url( $polldaddy_api_key ) + host allowlist before the request
 			$polldaddy_api_key = wp_remote_post( polldaddy_api_url( '/key' ), array(
```

### ⚫ XSS — `partials/poll-edit-form.php:62` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/partials/poll-edit-form.php
+++ b/partials/poll-edit-form.php
@@ -62 +62 @@
+										// FIX: esc_html( $checked )   /* or esc_attr / wp_kses_post depending on context */
 										<input type="checkbox"<?php echo esc_attr( $checked ); ?> value="yes" id="<?php echo esc_attr( $option ); ?>" name="<?php echo esc_attr( $option ); ?>" /> <?php echo esc_html( $label ); ?>
```

### ⚫ XSS — `partials/poll-edit-form.php:75` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/partials/poll-edit-form.php
+++ b/partials/poll-edit-form.php
@@ -75 +75 @@
+						// FIX: esc_html( $style )   /* or esc_attr / wp_kses_post depending on context */
 						<div id="numberChoices" name="numberChoices" style="padding-left:15px;<?php echo esc_attr( $style ); ?>">
```

### ⚫ XSS — `partials/poll-edit-form.php:140` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/partials/poll-edit-form.php
+++ b/partials/poll-edit-form.php
@@ -140 +140 @@
+									// FIX: esc_html( $checked )   /* or esc_attr / wp_kses_post depending on context */
 									<input type="radio"<?php echo esc_attr( $checked ); ?> value="<?php echo esc_attr( $value ); ?>" name="resultsType" id="resultsType-<?php echo esc_attr( $value ); ?>" /> <?php echo esc_html( $label ); ?>
```

### ⚫ XSS — `partials/poll-edit-form.php:171` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/partials/poll-edit-form.php
+++ b/partials/poll-edit-form.php
@@ -171 +171 @@
+									// FIX: esc_html( $checked )   /* or esc_attr / wp_kses_post depending on context */
 									<input class="block-repeat" type="radio"<?php echo esc_attr( $checked ); ?> value="<?php echo esc_attr( $value ); ?>" name="blockRepeatVotersType" id="blockRepeatVotersType-<?php echo esc_attr( $value ); ?>" /> <?php echo esc_html( $label ); ?>
```

### ⚫ XSS — `partials/poll-edit-form.php:228` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/partials/poll-edit-form.php
+++ b/partials/poll-edit-form.php
@@ -228 +228 @@
+									// FIX: esc_html( $checked )   /* or esc_attr / wp_kses_post depending on context */
 									<input type="radio"<?php echo esc_attr( $checked ); ?> value="<?php echo esc_attr( $value ); ?>" name="comments" id="comments-<?php echo esc_attr( $value ); ?>" /> <?php echo esc_html( $label ); ?>
```

### ⚫ XSS — `partials/poll-edit-form.php:694` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/partials/poll-edit-form.php
+++ b/partials/poll-edit-form.php
@@ -694 +694 @@
+											// FIX: esc_html( $style )   /* or esc_attr / wp_kses_post depending on context */
 											<option value="<?php echo (int) $style->_id; ?>"<?php echo esc_attr( $selected ); ?>><?php echo esc_html( $style->title ); ?></option>
```

### ⚫ XSS — `polldaddy-org.php:274` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/polldaddy-org.php
+++ b/polldaddy-org.php
@@ -274 +274 @@
+						// FIX: esc_html( $_POST['polldaddy_email'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" name="polldaddy_email" id="polldaddy-email" aria-required="true" size="40" value="<?php if ( isset( $_POST['polldaddy_email'] ) ) echo esc_attr( $_POST['polldaddy_email'] ); ?>" />
```

### ⚫ XSS — `polldaddy.php:4038` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/polldaddy.php
+++ b/polldaddy.php
@@ -4038 +4038 @@
+                      // FIX: esc_html( $exclude_post_ids )   /* or esc_attr / wp_kses_post depending on context */
                       <input type="text" name="exclude-post-ids" id="exclude-post-ids" value="<?php echo esc_attr( $exclude_post_ids ); ?>" />
```

### ⚫ XSS — `polldaddy.php:4062` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/polldaddy.php
+++ b/polldaddy.php
@@ -4062 +4062 @@
+                      // FIX: esc_html( $exclude_page_ids )   /* or esc_attr / wp_kses_post depending on context */
                       <input type="text" name="exclude-page-ids" id="exclude-page-ids" value="<?php echo esc_attr( $exclude_page_ids ); ?>" />
```

---

```
======================================
Round Summary

Target:          polldaddy
Version:         3.1.8
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 22
Root Cause:      update_option( 'polldaddy_api_key', $polldaddy_api_key );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

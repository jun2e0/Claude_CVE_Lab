# Vulnerability Scan Report — `wp-hide-security-enhancer` v2.8.9

- Generated: 2026-07-24 08:52:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3dfc8e41d6f200e0c7397472872f42a8e3fbf8d6cee71c92b287257c04c8f0b4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 RCE — `modules/components/login_captcha.php:366` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/modules/components/login_captcha.php
+++ b/modules/components/login_captcha.php
@@ -366 +366 @@
+                                        // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
                                         $value  =   call_user_func( $option_args['validation'], array ( 'value' =>  $value, 'field_key' => $option_key  ) );
```

### 🔵 RCE — `include/functions.class.php:211` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/include/functions.class.php
+++ b/include/functions.class.php
@@ -211 +211 @@
-                                            $value  =   call_user_func_array( $sanitize, array( $value ) );   
+                                            // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
+                                            $value  =   call_user_func_array( $sanitize, array( $value ) );
```

### ⚪ XSS — `modules/components/admin-login_php.php:383` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/components/admin-login_php.php
+++ b/modules/components/admin-login_php.php
@@ -383 +383 @@
+                        // FIX: esc_html( $custom_logo_image_id )   /* or esc_attr / wp_kses_post depending on context */
                         ?>" id="image_thumbnail" style="max-width: 320px;<?php  if ( empty ( $custom_logo_image_id ) ) { echo 'display: none'; }  ?>">
```

### ⚪ XSS — `modules/components/admin-login_php.php:388` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/components/admin-login_php.php
+++ b/modules/components/admin-login_php.php
@@ -388 +388 @@
+                        // FIX: esc_html( $custom_logo_image_id )   /* or esc_attr / wp_kses_post depending on context */
                         <button type="button" class="set_custom_images button-primary">Set Logo</button>  &nbsp; <button type="button" id="remove_custom_image" class="button" style="<?php  if ( empty ( $custom_logo_image_id ) ) { echo 'display: none'; }  ?>">Remove Logo</button>
```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/components/login_2fa_app.php:94` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:2fa_app_code_submit`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_app_code_submit() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `include/functions.class.php:2732` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/include/functions.class.php
+++ b/include/functions.class.php
@@ -2732 +2732 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $new_location, home_url() ) )
 wp_redirect( $new_location );
```

### ⚫ XSS — `modules/components/admin-login_php.php:387` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/components/admin-login_php.php
+++ b/modules/components/admin-login_php.php
@@ -387 +387 @@
+                        // FIX: esc_html( $custom_logo_image_id )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="hidden" id="custom_logo_image_id" name="custom_logo_image_id" value="<?php echo esc_html ( $custom_logo_image_id ) ?>" >
```

### ⚫ XSS — `modules/components/login_2fa.php:222` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/components/login_2fa.php
+++ b/modules/components/login_2fa.php
@@ -222 +222 @@
+                            // FIX: esc_html( $redirect_to )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="hidden" name="redirect_to"                         value="<?php echo esc_attr( $redirect_to ); ?>" />
```

### ⚫ XSS — `modules/components/login_2fa.php:223` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/components/login_2fa.php
+++ b/modules/components/login_2fa.php
@@ -223 +223 @@
+                            // FIX: esc_html( $rememberme )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="hidden" name="rememberme"          id="rememberme"     value="<?php echo esc_attr( $rememberme ); ?>" />
```

### ⚫ XSS — `modules/components/login_2fa_template_login_footer.php:108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/components/login_2fa_template_login_footer.php
+++ b/modules/components/login_2fa_template_login_footer.php
@@ -108 +108 @@
+                            // FIX: esc_html( $_GET['redirect_to'] )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="hidden" name="redirect_to" value="<?php echo esc_url( wp_unslash ( $_GET['redirect_to'] ) ); ?>" />
```

### ⚫ XSS — `modules/components/login_2fa_template_login_footer.php:112` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/components/login_2fa_template_login_footer.php
+++ b/modules/components/login_2fa_template_login_footer.php
@@ -112 +112 @@
+                            // FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="hidden" name="action" value="<?php echo esc_attr( wp_unslash ( $_GET['action'] ) ); ?>" />
```

---

```
======================================
Round Summary

Target:          wp-hide-security-enhancer
Version:         2.8.9
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 6
Root Cause:      $value  =   call_user_func( $option_args['validation'], array ( 'value' =>  $val
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

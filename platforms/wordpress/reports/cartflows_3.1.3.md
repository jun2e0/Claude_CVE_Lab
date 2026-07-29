# Vulnerability Scan Report — `cartflows` v3.1.3

- Generated: 2026-07-29 08:20:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4d58f4b797b9c533a39710245b6d7e64329b6361f53d543efefb0d5cd9448f78`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 9 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 LFI — `admin-core/ajax/debugger.php:117` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin-core/ajax/debugger.php
+++ b/admin-core/ajax/debugger.php
@@ -117 +117 @@
+// FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
 $file_content = file_get_contents( CARTFLOWS_LOG_DIR . $log_filename );
```

### 🟡 LFI — `admin-core/inc/admin-menu.php:916` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin-core/inc/admin-menu.php
+++ b/admin-core/inc/admin-menu.php
@@ -916 +916 @@
+// FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
 $file_content             = file_get_contents( CARTFLOWS_LOG_DIR . $viewed_log_file );
```

### 🟡 LFI — `admin-core/inc/log-status.php:235` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin-core/inc/log-status.php
+++ b/admin-core/inc/log-status.php
@@ -235 +235 @@
+// FIX: use an allowlist; validate_file($file_path) and restrict to a known base dir
 echo file_get_contents( $file_path ); //phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟡 LFI — `admin-legacy-core/ajax/debugger.php:117` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin-legacy-core/ajax/debugger.php
+++ b/admin-legacy-core/ajax/debugger.php
@@ -117 +117 @@
+// FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
 $file_content = file_get_contents( CARTFLOWS_LOG_DIR . $log_filename );
```

### 🟡 LFI — `admin-legacy-core/inc/admin-menu.php:939` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin-legacy-core/inc/admin-menu.php
+++ b/admin-legacy-core/inc/admin-menu.php
@@ -939 +939 @@
+// FIX: use an allowlist; validate_file($file_content) and restrict to a known base dir
 $file_content             = file_get_contents( CARTFLOWS_LOG_DIR . $viewed_log_file );
```

### 🟡 LFI — `admin-legacy-core/inc/log-status.php:224` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin-legacy-core/inc/log-status.php
+++ b/admin-legacy-core/inc/log-status.php
@@ -224 +224 @@
+// FIX: use an allowlist; validate_file($file_path) and restrict to a known base dir
 echo file_get_contents( $file_path ); //phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟡 LFI — `modules/checkout/classes/class-cartflows-checkout-markup.php:543` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/checkout/classes/class-cartflows-checkout-markup.php
+++ b/modules/checkout/classes/class-cartflows-checkout-markup.php
@@ -543 +543 @@
+// FIX: use an allowlist; validate_file($template_layout) and restrict to a known base dir
 include $template_layout;
```

### 🟡 LFI — `modules/checkout/classes/class-cartflows-checkout-markup.php:2145` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/checkout/classes/class-cartflows-checkout-markup.php
+++ b/modules/checkout/classes/class-cartflows-checkout-markup.php
@@ -2145 +2145 @@
+// FIX: use an allowlist; validate_file($path_to_order_review_template) and restrict to a known base dir
 include $path_to_order_review_template;
```

### 🟡 LFI — `modules/thankyou/classes/class-cartflows-thankyou-markup.php:341` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/thankyou/classes/class-cartflows-thankyou-markup.php
+++ b/modules/thankyou/classes/class-cartflows-thankyou-markup.php
@@ -341 +341 @@
+// FIX: use an allowlist; validate_file($custom_template) and restrict to a known base dir
 include $custom_template;
```

### 🟢 RCE — `libraries/bsf-analytics/class-bsf-analytics-events.php:232` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $value)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/libraries/bsf-analytics/class-bsf-analytics-events.php
+++ b/libraries/bsf-analytics/class-bsf-analytics-events.php
@@ -232 +232 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 call_user_func( $this->option_resolver['update'], $key, $value );
```

### 🔵 FILE_UPLOAD — `modules/checkout/classes/class-cartflows-checkout-ajax.php:344` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/modules/checkout/classes/class-cartflows-checkout-ajax.php
+++ b/modules/checkout/classes/class-cartflows-checkout-ajax.php
@@ -344 +344 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$result = $this->move_uploaded_file( $file );
```

### ⚪ FILE_UPLOAD — `modules/checkout/classes/class-cartflows-checkout-ajax.php:427` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/checkout/classes/class-cartflows-checkout-ajax.php
+++ b/modules/checkout/classes/class-cartflows-checkout-ajax.php
@@ -427 +427 @@
+	// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 	private function move_uploaded_file( array $file ) {
```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/checkout/classes/class-cartflows-checkout-ajax.php:54` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wcf_check_email_exists`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler check_email_exists() dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['check-email-exist'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/checkout/classes/class-cartflows-checkout-ajax.php:58` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wcf_upload_checkout_file`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler upload_checkout_file() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wcf-file-upload'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/checkout/classes/class-cartflows-checkout-ajax.php:57` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcf_upload_checkout_file`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax upload_checkout_file() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `admin-core/ajax/onboarding.php:237` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin-core/ajax/onboarding.php
+++ b/admin-core/ajax/onboarding.php
@@ -237 +237 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $target_url, $api_args );
```

### ⚫ SSRF — `wizard/ajax/wizard.php:227` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wizard/ajax/wizard.php
+++ b/wizard/ajax/wizard.php
@@ -227 +227 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $target_url, $api_args );
```

### ⚫ XSS — `modules/checkout/classes/layouts/class-cartflows-instant-checkout.php:266` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/checkout/classes/layouts/class-cartflows-instant-checkout.php
+++ b/modules/checkout/classes/layouts/class-cartflows-instant-checkout.php
@@ -266 +266 @@
+				// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 				<li class="wcf-ic-breadcrumb-item"><a href="<?php echo esc_url( $url ); ?>"> <?php echo esc_html( get_the_title( $post_id ) ); ?></a></li> <?php echo esc_html( $separator ); ?>
```

---

```
======================================
Round Summary

Target:          cartflows
Version:         3.1.3
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      15  FalsePositives(x-verified): 3
Root Cause:      $file_content = file_get_contents( CARTFLOWS_LOG_DIR . $log_filename );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

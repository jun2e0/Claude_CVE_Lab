# Vulnerability Scan Report — `cf7-redirect-thank-you-page` v1.2.1

- Generated: 2026-07-27 11:14:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `58ff3c967278d75094add1fb95c3a0f5b7700701834f8a1c96906b89e4e4740b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/modules/payments/cpt.php:317` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/modules/payments/cpt.php
+++ b/includes/modules/payments/cpt.php
@@ -317 +317 @@
+			// FIX: esc_html( $status )   /* or esc_attr / wp_kses_post depending on context */
 			echo cf7rl_get_payment_status_label($status);
```

### 🟡 SSRF — `includes/modules/payments/ppcp_frontend.php:78` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/modules/payments/ppcp_frontend.php
+++ b/includes/modules/payments/ppcp_frontend.php
@@ -78 +78 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### ⚪ HEADER_INJECTION — `includes/modules/payments/redirect_methods.php:233` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/modules/payments/redirect_methods.php
+++ b/includes/modules/payments/redirect_methods.php
@@ -233 +233 @@
+			// FIX: strip CR/LF and sanitize before header( $gateway )
 			setcookie('cf7rl_gateway', 				$gateway, time()+3600, COOKIEPATH, COOKIE_DOMAIN, is_ssl(), true);
```

### ⚪ HEADER_INJECTION — `includes/modules/payments/redirect_methods.php:234` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/modules/payments/redirect_methods.php
+++ b/includes/modules/payments/redirect_methods.php
@@ -234 +234 @@
+			// FIX: strip CR/LF and sanitize before header( $amount_total )
 			setcookie('cf7rl_amount_total', 		$amount_total, time()+3600, COOKIEPATH, COOKIE_DOMAIN, is_ssl(), true);
```

### ⚪ HEADER_INJECTION — `includes/modules/payments/redirect_methods.php:236` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/modules/payments/redirect_methods.php
+++ b/includes/modules/payments/redirect_methods.php
@@ -236 +236 @@
+			// FIX: strip CR/LF and sanitize before header( $stripe_email )
 			setcookie('cf7rl_stripe_email', 		$stripe_email, time()+3600, COOKIEPATH, COOKIE_DOMAIN, is_ssl(), true);
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/redirect_methods.php:67` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:cf7rl_get_form_thank`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler cf7rl_get_form_thank_callback() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['cf7rl_thank_you_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/modules/payments/paypal_handler.php:75` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/modules/payments/paypal_handler.php
+++ b/includes/modules/payments/paypal_handler.php
@@ -75 +75 @@
+	// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 	$payload = file_get_contents('php://input');
```

### ⚫ LFI — `includes/modules/payments/stripe_handler.php:164` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/modules/payments/stripe_handler.php
+++ b/includes/modules/payments/stripe_handler.php
@@ -164 +164 @@
+    // FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
     $payload = @file_get_contents('php://input');
```

### ⚫ DESERIALIZE — `includes/modules/database_submissions/database_functions.php:213` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/modules/database_submissions/database_functions.php
+++ b/includes/modules/database_submissions/database_functions.php
@@ -213 +213 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = maybe_unserialize( $result->submission_data );
```

### ⚫ DESERIALIZE — `includes/modules/database_submissions/database_functions.php:242` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/modules/database_submissions/database_functions.php
+++ b/includes/modules/database_submissions/database_functions.php
@@ -242 +242 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = maybe_unserialize( $result->submission_data );
```

### ⚫ SSRF — `includes/modules/recaptcha/recaptcha_functions.php:43` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $response)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/modules/recaptcha/recaptcha_functions.php
+++ b/includes/modules/recaptcha/recaptcha_functions.php
@@ -43 +43 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($verify_url, array(
```

---

```
======================================
Round Summary

Target:          cf7-redirect-thank-you-page
Version:         1.2.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 5
Root Cause:      echo cf7rl_get_payment_status_label($status);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

# Vulnerability Scan Report — `email-subscribers` v5.9.30

- Generated: 2026-07-23 03:21:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5df1683154fc809681c667d6169694978cba28a434e4efaf0ca98570b22659d0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 5 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 OPEN_REDIRECT — `lite/includes/classes/class-es-handle-subscription.php:781` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/lite/includes/classes/class-es-handle-subscription.php
+++ b/lite/includes/classes/class-es-handle-subscription.php
@@ -781 +781 @@
+									// FIX: wp_safe_redirect( wp_validate_redirect( $response['redirection_url'], home_url() ) )
 									wp_redirect( $response['redirection_url'] );
```

### 🟠 OPEN_REDIRECT — `lite/includes/classes/class-es-handle-subscription.php:793` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/lite/includes/classes/class-es-handle-subscription.php
+++ b/lite/includes/classes/class-es-handle-subscription.php
@@ -793 +793 @@
+						// FIX: wp_safe_redirect( wp_validate_redirect( $response['redirection_url'], home_url() ) )
 						wp_redirect( $response['redirection_url'] );
```

### 🟢 RCE — `lite/includes/classes/class-es-router.php:90` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/lite/includes/classes/class-es-router.php
+++ b/lite/includes/classes/class-es-router.php
@@ -90 +90 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 }			$result = call_user_func( array( $handler_class, $method ), $data );
```

### 🟢 SSRF — `lite/includes/feedback/class-ig-feedback.php:2048` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/lite/includes/feedback/class-ig-feedback.php
+++ b/lite/includes/feedback/class-ig-feedback.php
@@ -2048 +2048 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response         = wp_remote_post( $this->get_api_url( $is_dev_mode ), $args );
```

### 🟣 BROKEN_ACCESS_CONTROL — `lite/admin/class-email-subscribers-admin.php:65` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:es_klawoo_subscribe`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax klawoo_subscribe() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lite/admin/class-email-subscribers-admin.php:111` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ig_es_dismiss_post_duplicator_promotion_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_post_duplicator_promotion_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lite/admin/class-email-subscribers-admin.php:114` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ig_es_dismiss_ig_engage_promotion_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_ig_engage_promotion_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lite/includes/services/class-es-service-email-sending.php:132` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ig_es_dismiss_ess_free_limit_decrease_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_ess_free_limit_decrease_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lite/includes/services/class-es-service-email-sending.php:134` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ig_es_dismiss_ess_fallback_removal_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_ess_fallback_removal_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `lite/admin/class-email-subscribers-admin.php:663` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/lite/admin/class-email-subscribers-admin.php
+++ b/lite/admin/class-email-subscribers-admin.php
@@ -663 +663 @@
+// FIX: wp_http_validate_url( $request_response ) + host allowlist before the request
 $request_response = wp_remote_request( $url, $options );
```

### ⚫ XSS — `lite/includes/premium-services-ui/class-ig-es-premium-services-ui.php:389` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/includes/premium-services-ui/class-ig-es-premium-services-ui.php
+++ b/lite/includes/premium-services-ui/class-ig-es-premium-services-ui.php
@@ -389 +389 @@
+			// FIX: esc_html( $es_utm_campaign )   /* or esc_attr / wp_kses_post depending on context */
 			<input style="margin: 0.20rem 0;" type="text" name="es_utm_campaign" value="<?php echo esc_attr( $es_utm_campaign ); ?>" placeholder="<?php echo esc_html__( 'Campaign Name', 'email-subscribers' ); ?>" id="es_utm_campaign"/><br/>
```

---

```
======================================
Round Summary

Target:          email-subscribers
Version:         5.9.30
Finding:         open_redirect via wp_redirect
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 2
Root Cause:      wp_redirect( $response['redirection_url'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

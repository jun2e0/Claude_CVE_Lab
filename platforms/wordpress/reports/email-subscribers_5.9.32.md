# Vulnerability Scan Report — `email-subscribers` v5.9.32

- Generated: 2026-07-30 08:36:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `83d7568922da04319f489eaa60fc0186e790d4eccbd6bc1857fcf8d596e12740`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 8 |
| ⚫ likely_false_positive | 2 |

> Knowledge base has 11 prior record(s) for this plugin (consulted to avoid repeat false positives).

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

### 🟡 LFI — `lite/includes/classes/class-email-subscribers-logs.php:93` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lite/includes/classes/class-email-subscribers-logs.php
+++ b/lite/includes/classes/class-email-subscribers-logs.php
@@ -93 +93 @@
+// FIX: use an allowlist; validate_file($log_file_name) and restrict to a known base dir
 <pre id="ig_es_log_content"><?php echo esc_html__( file_get_contents( IG_LOG_DIR . $log_file_name ) ); ?></pre>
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

### 🟣 BROKEN_ACCESS_CONTROL — `lite/admin/class-email-subscribers-admin.php:116` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ig_es_save_upsell_flow`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ig_es_save_upsell_flow() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lite/includes/classes/class-es-gutenberg-editor.php:69` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ig_es_convert_to_mjml`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ig_es_convert_to_mjml_ajax() reads/renders post content or meta (via a helper it calls), writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `lite/includes/classes/class-es-handle-subscription.php:156` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:es_add_subscriber`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler process_ajax_request() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['es-subscribe'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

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

### ⚫ SSRF — `lite/admin/class-email-subscribers-admin.php:713` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/lite/admin/class-email-subscribers-admin.php
+++ b/lite/admin/class-email-subscribers-admin.php
@@ -713 +713 @@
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
Version:         5.9.32
Finding:         open_redirect via wp_redirect
Status:          likely_true_positive
Candidates:      13  FalsePositives(x-verified): 2
Root Cause:      wp_redirect( $response['redirection_url'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

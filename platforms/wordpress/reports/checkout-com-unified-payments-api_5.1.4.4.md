# Vulnerability Scan Report — `checkout-com-unified-payments-api` v5.1.4.4

- Generated: 2026-09-16 04:16:20Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8fa9562d30d18ba1f89b6c35cb38540e34a5d6ec66afed728d0e36481db90b47`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 7 |
| 🔶 axis_review | 2 |
| 🟣 authz_review | 9 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 9 |
| ⚫ likely_false_positive | 10 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `flow-integration/class-wc-gateway-checkout-com-flow.php:9489` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/flow-integration/class-wc-gateway-checkout-com-flow.php
+++ b/flow-integration/class-wc-gateway-checkout-com-flow.php
@@ -9489 +9489 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SSRF — `includes/class-wc-gateway-checkout-com-apple-pay.php:2029` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gateway-checkout-com-apple-pay.php
+++ b/includes/class-wc-gateway-checkout-com-apple-pay.php
@@ -2029 +2029 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SSRF — `includes/class-wc-gateway-checkout-com-apple-pay.php:2078` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gateway-checkout-com-apple-pay.php
+++ b/includes/class-wc-gateway-checkout-com-apple-pay.php
@@ -2078 +2078 @@
+// FIX: wp_http_validate_url( $response_retry ) + host allowlist before the request
 $response_retry = wp_remote_post(
```

### 🟡 SSRF — `includes/class-wc-gateway-checkout-com-apple-pay.php:2379` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gateway-checkout-com-apple-pay.php
+++ b/includes/class-wc-gateway-checkout-com-apple-pay.php
@@ -2379 +2379 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SSRF — `includes/class-wc-gateway-checkout-com-apple-pay.php:2421` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gateway-checkout-com-apple-pay.php
+++ b/includes/class-wc-gateway-checkout-com-apple-pay.php
@@ -2421 +2421 @@
+// FIX: wp_http_validate_url( $response_retry ) + host allowlist before the request
 $response_retry = wp_remote_post(
```

### 🟡 SSRF — `includes/class-wc-gateway-checkout-com-apple-pay.php:2563` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gateway-checkout-com-apple-pay.php
+++ b/includes/class-wc-gateway-checkout-com-apple-pay.php
@@ -2563 +2563 @@
+// FIX: wp_http_validate_url( $response_retry ) + host allowlist before the request
 $response_retry = wp_remote_post(
```

### 🟡 SSRF — `woocommerce-gateway-checkout-com.php:2315` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/woocommerce-gateway-checkout-com.php
+++ b/woocommerce-gateway-checkout-com.php
@@ -2315 +2315 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get(
```

### 🟢 PATH_TRAVERSAL — `includes/class-wc-gateway-checkout-com-apple-pay.php:2255` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [second-order stored->read]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gateway-checkout-com-apple-pay.php
+++ b/includes/class-wc-gateway-checkout-com-apple-pay.php
@@ -2255 +2255 @@
+// FIX: sanitize_file_name( basename( $temp_der_path ) ) + base-dir containment check
 file_put_contents( $temp_der_path, $certificate_der );
```

### 🟢 PATH_TRAVERSAL — `includes/class-wc-gateway-checkout-com-apple-pay.php:3108` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gateway-checkout-com-apple-pay.php
+++ b/includes/class-wc-gateway-checkout-com-apple-pay.php
@@ -3108 +3108 @@
+// FIX: sanitize_file_name( basename( $temp_der ) ) + base-dir containment check
 file_put_contents( $temp_der, $certificate_der );
```

### 🟢 OPTIONS_WRITE — `includes/class-wc-gateway-checkout-com-cards.php:480` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gateway-checkout-com-cards.php
+++ b/includes/class-wc-gateway-checkout-com-cards.php
@@ -480 +480 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'woocommerce_wc_checkout_com_cards_settings', $settings );
```

### 🟢 OPTIONS_WRITE — `includes/class-wc-gateway-checkout-com-cards.php:535` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gateway-checkout-com-cards.php
+++ b/includes/class-wc-gateway-checkout-com-cards.php
@@ -535 +535 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'woocommerce_wc_checkout_com_cards_settings', $settings );
```

### 🔵 PATH_TRAVERSAL — `includes/class-wc-gateway-checkout-com-apple-pay.php:2853` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_put_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gateway-checkout-com-apple-pay.php
+++ b/includes/class-wc-gateway-checkout-com-apple-pay.php
@@ -2853 +2853 @@
+		// FIX: sanitize_file_name( basename( $file_saved ) ) + base-dir containment check
 		$file_saved = file_put_contents( $file_path, $file_content );
```

### 🔵 PATH_TRAVERSAL — `includes/class-wc-gateway-checkout-com-apple-pay.php:2879` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_put_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gateway-checkout-com-apple-pay.php
+++ b/includes/class-wc-gateway-checkout-com-apple-pay.php
@@ -2879 +2879 @@
+			// FIX: sanitize_file_name( basename( $file_path_no_ext ) ) + base-dir containment check
 			file_put_contents( $file_path_no_ext, $file_content );
```

### 🟣 BROKEN_ACCESS_CONTROL — `woocommerce-gateway-checkout-com.php:2177` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:cko_flow_create_order`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler cko_ajax_flow_create_order() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `woocommerce-gateway-checkout-com.php:2179` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:cko_flow_submit_payment_session`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler cko_ajax_flow_submit_payment_session() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `woocommerce-gateway-checkout-com.php:2467` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:get_cart_info`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler cko_get_updated_cart_info() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['cko_flow_payment_session'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `flow-integration/class-wc-gateway-checkout-com-flow.php:135` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:cko_flow_create_failed_order`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_create_failed_order() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['woocommerce-process_checkout'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `flow-integration/class-wc-gateway-checkout-com-flow.php:80` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:wc_checkoutcom_webhook`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler webhook_handler() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `flow-integration/class-wc-gateway-checkout-com-flow.php:84` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:wc_checkoutcom_flow_process`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler handle_3ds_return() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `flow-integration/class-wc-gateway-checkout-com-flow.php:134` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cko_flow_create_failed_order`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_create_failed_order() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wc-gateway-checkout-com-cards.php:81` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:wc_checkoutcom_callback`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler callback_handler() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wc-gateway-checkout-com-cards.php:90` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:wc_checkoutcom_webhook`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler webhook_handler() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `flow-integration/class-wc-gateway-checkout-com-flow.php:4430` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with != not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with != not hash_equals (HIGH) from UNSLASHED-REQUEST in handle_3ds_return - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `flow-integration/class-wc-gateway-checkout-com-flow.php:9153` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with != not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with != not hash_equals (HIGH) from SLASHED-REQUEST in ajax_save_payment_session_id - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `flow-integration/class-wc-gateway-checkout-com-flow.php:8225` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/flow-integration/class-wc-gateway-checkout-com-flow.php
+++ b/flow-integration/class-wc-gateway-checkout-com-flow.php
@@ -8225 +8225 @@
+			// FIX: use an allowlist; validate_file($json_params) and restrict to a known base dir
 			$json_params = file_get_contents( 'php://input' );
```

### ⚫ LFI — `flow-integration/class-wc-gateway-checkout-com-flow.php:8417` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/flow-integration/class-wc-gateway-checkout-com-flow.php
+++ b/flow-integration/class-wc-gateway-checkout-com-flow.php
@@ -8417 +8417 @@
+			// FIX: use an allowlist; validate_file($json_body) and restrict to a known base dir
 			$json_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/class-wc-gateway-checkout-com-cards.php:1277` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gateway-checkout-com-cards.php
+++ b/includes/class-wc-gateway-checkout-com-cards.php
@@ -1277 +1277 @@
+		// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 		$data = json_decode( file_get_contents( 'php://input' ) );
```

### ⚫ LFI — `includes/class-wc-gateway-checkout-com-cards.php:1319` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gateway-checkout-com-cards.php
+++ b/includes/class-wc-gateway-checkout-com-cards.php
@@ -1319 +1319 @@
+		// FIX: use an allowlist; validate_file($raw_event) and restrict to a known base dir
 		$raw_event     = file_get_contents( 'php://input' );
```

### ⚫ SSRF — `flow-integration/class-wc-gateway-checkout-com-flow.php:7776` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/flow-integration/class-wc-gateway-checkout-com-flow.php
+++ b/flow-integration/class-wc-gateway-checkout-com-flow.php
@@ -7776 +7776 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $api_url, $request_args );
```

### ⚫ SSRF — `includes/class-wc-gateway-checkout-com-apple-pay.php:1570` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gateway-checkout-com-apple-pay.php
+++ b/includes/class-wc-gateway-checkout-com-apple-pay.php
@@ -1570 +1570 @@
+// FIX: wp_http_validate_url( $ch ) + host allowlist before the request
 curl_setopt( $ch, CURLOPT_URL, $url );
```

### ⚫ LFI — `flow-integration/class-wc-gateway-checkout-com-flow.php:8301` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/flow-integration/class-wc-gateway-checkout-com-flow.php
+++ b/flow-integration/class-wc-gateway-checkout-com-flow.php
@@ -8301 +8301 @@
+				// FIX: use an allowlist; validate_file($json_params) and restrict to a known base dir
 				$json_params = file_get_contents( 'php://input' );
```

### ⚫ LFI — `flow-integration/class-wc-gateway-checkout-com-flow.php:6514` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/flow-integration/class-wc-gateway-checkout-com-flow.php
+++ b/flow-integration/class-wc-gateway-checkout-com-flow.php
@@ -6514 +6514 @@
+			// FIX: use an allowlist; validate_file($raw_input) and restrict to a known base dir
 			$raw_input = file_get_contents( 'php://input' );
```

### ⚫ LFI — `flow-integration/class-wc-gateway-checkout-com-flow.php:6580` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/flow-integration/class-wc-gateway-checkout-com-flow.php
+++ b/flow-integration/class-wc-gateway-checkout-com-flow.php
@@ -6580 +6580 @@
+		// FIX: use an allowlist; validate_file($raw_event) and restrict to a known base dir
 		$raw_event     = file_get_contents( 'php://input' );
```

### ⚫ SSRF — `includes/class-wc-gateway-checkout-com-apple-pay.php:1570` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `raw cURL`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). axis ssrf: SLASHED-REQUEST reaches an unvalidated raw cURL from SLASHED-REQUEST in applepay_sesion, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          checkout-com-unified-payments-api
Version:         5.1.4.4
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      24  FalsePositives(x-verified): 10
Root Cause:      $response = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

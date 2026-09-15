# Vulnerability Scan Report — `moyasar` v8.3.4

- Generated: 2026-09-15 10:22:19Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b9b4f945fd6dbfde33d1ad518ee8a2b34d4a18b24969924a3558272382af380a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 3 |
| 🟣 authz_review | 4 |
| 🧭 sweep_review | 1 |
| 🟢 likely_true_positive_dataflow | 12 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 4 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/gateways/class-wc-gateway-moyasar-samsung-pay.php:112` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/gateways/class-wc-gateway-moyasar-samsung-pay.php
+++ b/includes/gateways/class-wc-gateway-moyasar-samsung-pay.php
@@ -112 +112 @@
+            // FIX: esc_html( $order_id )   /* or esc_attr / wp_kses_post depending on context */
             Moyasar_Helper::log( "Samsung Pay Error: Token missing or malformed for Order #$order_id. Raw input: " . ( is_string( $raw_token ) ? $raw_token : print_r( $raw_token, true ) ), 'error' );
```

### 🟠 SSRF — `includes/gateways/class-wc-gateway-moyasar-stc-pay.php:281` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/gateways/class-wc-gateway-moyasar-stc-pay.php
+++ b/includes/gateways/class-wc-gateway-moyasar-stc-pay.php
@@ -281 +281 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $transaction_url, array(
```

### 🟢 PATH_TRAVERSAL — `includes/admin/class-moyasar-admin.php:882` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $content)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-moyasar-admin.php
+++ b/includes/admin/class-moyasar-admin.php
@@ -882 +882 @@
+// FIX: sanitize_file_name( basename( $content ) ) + base-dir containment check
 return false !== file_put_contents( self::get_apple_pay_domain_file_path(), $content ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
```

### 🟢 OPTIONS_WRITE — `includes/admin/class-moyasar-admin.php:962` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-moyasar-admin.php
+++ b/includes/admin/class-moyasar-admin.php
@@ -962 +962 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'woocommerce_moyasar_settings', $settings );
```

### 🟢 SSRF — `includes/class-moyasar-api.php:76` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $endpoint)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class-moyasar-api.php
+++ b/includes/class-moyasar-api.php
@@ -76 +76 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( $url, $args );
```

### 🟢 OPTIONS_WRITE — `includes/class-moyasar-helper.php:305` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-moyasar-helper.php
+++ b/includes/class-moyasar-helper.php
@@ -305 +305 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('woocommerce_moyasar_settings', $main_settings);
```

### 🟢 OPTIONS_WRITE — `includes/class-moyasar-helper.php:830` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $order)]: taint reaches add_option

**Suggested fix (diff):**

```diff
--- a/includes/class-moyasar-helper.php
+++ b/includes/class-moyasar-helper.php
@@ -830 +830 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 if ( ! add_option( $lock_key, $now, '', 'no' ) ) {
```

### 🟢 OPTIONS_WRITE — `includes/class-moyasar-helper.php:836` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $order)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-moyasar-helper.php
+++ b/includes/class-moyasar-helper.php
@@ -836 +836 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $lock_key, $now );
```

### 🟢 OPTIONS_WRITE — `includes/class-moyasar-helper.php:854` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $order)]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/includes/class-moyasar-helper.php
+++ b/includes/class-moyasar-helper.php
@@ -854 +854 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 delete_option( $lock_key );
```

### 🟢 OPTIONS_WRITE — `includes/class-moyasar-helper.php:918` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $order)]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/includes/class-moyasar-helper.php
+++ b/includes/class-moyasar-helper.php
@@ -918 +918 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 delete_option( $lock_key );
```

### 🟢 OPTIONS_WRITE — `includes/class-moyasar.php:160` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-moyasar.php
+++ b/includes/class-moyasar.php
@@ -160 +160 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'woocommerce_moyasar_settings', $main_settings );
```

### 🟢 OPTIONS_WRITE — `includes/class-moyasar.php:697` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-moyasar.php
+++ b/includes/class-moyasar.php
@@ -697 +697 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'woocommerce_moyasar_settings', $v8_settings );
```

### 🟢 OPTIONS_WRITE — `includes/class-moyasar.php:779` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-moyasar.php
+++ b/includes/class-moyasar.php
@@ -779 +779 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'woocommerce_moyasar_settings', $new_settings );
```

### 🟢 XSS — `includes/gateways/class-wc-gateway-moyasar-cc.php:500` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/gateways/class-wc-gateway-moyasar-cc.php
+++ b/includes/gateways/class-wc-gateway-moyasar-cc.php
@@ -500 +500 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 $this->logger->debug( 'Moyasar Verify Token Response: ' . print_r( $token_info, true ), array( 'source' => 'moyasar_cc' ) );
```

### 🔵 LFI — `includes/admin/class-moyasar-admin.php:943` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-moyasar-admin.php
+++ b/includes/admin/class-moyasar-admin.php
@@ -943 +943 @@
+                    // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
                     $content = file_get_contents( $file['tmp_name'] );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-moyasar-callback.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:moyasar_callback`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler handle_callback() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-moyasar-webhook.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:moyasar_webhook`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler handle_webhook() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/gateways/class-wc-gateway-moyasar-apple-pay.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:moyasar_apple_pay_authorized`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_authorize_payment() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/gateways/class-wc-gateway-moyasar-stc-pay.php:43` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:moyasar_stc_pay_init`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'moyasar_stc_pay_init' -> ajax_init_payment() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

### 🔶 SSRF — `includes/gateways/class-wc-gateway-moyasar-stc-pay.php:281` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** axis ssrf: SLASHED-REQUEST reaches an unvalidated wp_remote_* (no validation) from SLASHED-REQUEST in ajax_confirm_payment, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/gateways/class-wc-gateway-moyasar-apple-pay.php:410` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:CRITICAL+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_authorize_payment is [PUBLIC | CRITICAL+SENSITIVE] with guard=moyasar_apple_pay_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/gateways/class-wc-gateway-moyasar-stc-pay.php:227` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_confirm_payment is [PUBLIC | CRITICAL] with guard=moyasar_stc_confirm and no capability check

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `?:0` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_nopriv_moyasar_apple_pay_authorized -> ajax_authorize_payment`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point wp_ajax_nopriv_moyasar_apple_pay_authorized reaches ajax_authorize_payment() with NO authorization guard, and that path touches credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/class-moyasar-webhook.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-moyasar-webhook.php
+++ b/includes/class-moyasar-webhook.php
@@ -21 +21 @@
+        // FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
         $payload = file_get_contents( 'php://input' );
```

### ⚫ XSS — `includes/gateways/class-wc-gateway-moyasar-cc.php:642` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/gateways/class-wc-gateway-moyasar-cc.php
+++ b/includes/gateways/class-wc-gateway-moyasar-cc.php
@@ -642 +642 @@
+            // FIX: esc_html( $token )   /* or esc_attr / wp_kses_post depending on context */
             data-token_id="<?php echo esc_attr( $token->get_id() ); ?>"
```

---

```
======================================
Round Summary

Target:          moyasar
Version:         8.3.4
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      23  FalsePositives(x-verified): 2
Root Cause:      Moyasar_Helper::log( "Samsung Pay Error: Token missing or malformed for Order #$
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

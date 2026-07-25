# Vulnerability Scan Report — `wp-helper-lite` v4.7.5

- Generated: 2026-07-25 15:27:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9df4a17340d76dc356fac8f3e5fea0fac9d2161bd3fa8dd82d7341619d4bce67`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 6 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟠 LFI — `functions/class.wps-frontend-setup-function.php:1727` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/functions/class.wps-frontend-setup-function.php
+++ b/functions/class.wps-frontend-setup-function.php
@@ -1727 +1727 @@
+// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 require( $this->pathViewPages . $tpl_file );
```

### 🟡 XSS — `views/frontend/pages/thank_you.php:96` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/frontend/pages/thank_you.php
+++ b/views/frontend/pages/thank_you.php
@@ -96 +96 @@
+// FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
 <p><strong>Phương thức thanh toán:</strong> <?php echo $order->get_payment_method_title() ?></p>
```

### 🟡 XSS — `views/frontend/pages/thank_you.php:100` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/frontend/pages/thank_you.php
+++ b/views/frontend/pages/thank_you.php
@@ -100 +100 @@
+// FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
 <p><strong>Nội dung chuyển khoản:</strong> #<?php echo $order->get_order_number(); ?></p>
```

### 🟡 XSS — `views/frontend/pages/thank_you.php:115` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/frontend/pages/thank_you.php
+++ b/views/frontend/pages/thank_you.php
@@ -115 +115 @@
+// FIX: esc_html( $item['name'] )   /* or esc_attr / wp_kses_post depending on context */
 <td> <?php echo $item['name'];   ?></td>
```

### 🟡 XSS — `views/frontend/pages/thank_you.php:122` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/frontend/pages/thank_you.php
+++ b/views/frontend/pages/thank_you.php
@@ -122 +122 @@
+// FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
 <td><?php echo wc_price($order->get_total() + $order->get_discount_total())  ?></td>
```

### 🟡 XSS — `views/frontend/pages/thank_you.php:126` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/frontend/pages/thank_you.php
+++ b/views/frontend/pages/thank_you.php
@@ -126 +126 @@
+// FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
 <td><?php echo wc_price($order->get_discount_total())  ?></td>
```

### 🟡 XSS — `views/frontend/pages/thank_you.php:130` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/frontend/pages/thank_you.php
+++ b/views/frontend/pages/thank_you.php
@@ -130 +130 @@
+// FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
 <td><?php echo wc_price($order->get_subtotal())  ?></td>
```

### 🟢 XSS — `functions/class.wps-frontend-setup-function.php:1460` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/functions/class.wps-frontend-setup-function.php
+++ b/functions/class.wps-frontend-setup-function.php
@@ -1460 +1460 @@
+// FIX: esc_html( $company )   /* or esc_attr / wp_kses_post depending on context */
 if ( $company ) echo 'Tên công ty: ' . $company . "\n";
```

### 🟢 LFI — `functions/class.wps-frontend-setup-function.php:1758` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/functions/class.wps-frontend-setup-function.php
+++ b/functions/class.wps-frontend-setup-function.php
@@ -1758 +1758 @@
+// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 require( $this->pathViewPages . $tpl_file );
```

### 🔵 XSS — `functions/class.wps-admin-setup-function.php:536` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/functions/class.wps-admin-setup-function.php
+++ b/functions/class.wps-admin-setup-function.php
@@ -536 +536 @@
+                // FIX: esc_html( $_POST['_token'] )   /* or esc_attr / wp_kses_post depending on context */
                 if (!wp_verify_nonce($_POST['_token'], '_token')) exit();
```

### 🔵 FILE_UPLOAD — `functions/class.wps-frontend-setup-function.php:2235` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/functions/class.wps-frontend-setup-function.php
+++ b/functions/class.wps-frontend-setup-function.php
@@ -2235 +2235 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             $uploaded  = wp_handle_upload($_FILES['receipt'], $overrides);
```

### 🔵 XSS — `views/admin/pages/security-extention-main.php:41` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/admin/pages/security-extention-main.php
+++ b/views/admin/pages/security-extention-main.php
@@ -41 +41 @@
+    // FIX: esc_html( $_POST['_token'] )   /* or esc_attr / wp_kses_post depending on context */
     if (!wp_verify_nonce($_POST['_token'] ?? '', '_token')) exit();
```

### ⚪ XSS — `views/admin/pages/wpaap-ai-payment/logs.php:793` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/admin/pages/wpaap-ai-payment/logs.php
+++ b/views/admin/pages/wpaap-ai-payment/logs.php
@@ -793 +793 @@
+                                        // FIX: esc_html( $sort_dir )   /* or esc_attr / wp_kses_post depending on context */
                                         <?php echo $sort_dir === 'asc' ? '↑' : '↓'; ?>
```

### 🟣 BROKEN_ACCESS_CONTROL — `functions/class.wps-frontend-setup-function.php:2039` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:whp_upload_receipt`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler whp_ajax_upload_receipt() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['whp_confirm_transfer_'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `functions/class.wps-frontend-setup-function.php:2040` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:whp_upload_receipt`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax whp_ajax_upload_receipt() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `functions/wph-captcha.php:682` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/wph-captcha.php
+++ b/functions/wph-captcha.php
@@ -682 +682 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response   = wp_remote_post( 'https://challenges.cloudflare.com/turnstile/v0/siteverify', array(
```

### ⚫ SSRF — `functions/wph-captcha.php:694` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/wph-captcha.php
+++ b/functions/wph-captcha.php
@@ -694 +694 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response   = wp_remote_post( 'https://api.hcaptcha.com/siteverify', array(
```

### ⚫ XSS — `views/admin/pages/wpaap-ai-payment/logs.php:789` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/pages/wpaap-ai-payment/logs.php
+++ b/views/admin/pages/wpaap-ai-payment/logs.php
@@ -789 +789 @@
+                                // FIX: esc_html( $sort_dir )   /* or esc_attr / wp_kses_post depending on context */
                                 <a href="<?php echo esc_url( add_query_arg( [ 'apl_sort' => $sort_dir === 'asc' ? 'desc' : 'asc', 'apl_page' => 1 ], $paginate_base ) ); ?>"
```

### ⚫ XSS — `views/admin/pages/wpaap-ai-payment/verify.php:802` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/pages/wpaap-ai-payment/verify.php
+++ b/views/admin/pages/wpaap-ai-payment/verify.php
@@ -802 +802 @@
+// FIX: esc_html( $_GET['order_id'] )   /* or esc_attr / wp_kses_post depending on context */
 var _aipvPreselect  = <?php echo absint( $_GET['order_id'] ?? 0 ); ?>;
```

### ⚫ XSS — `views/frontend/elements/vat.php:239` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/frontend/elements/vat.php
+++ b/views/frontend/elements/vat.php
@@ -239 +239 @@
+                        // FIX: esc_html( $_POST['billing_vat_company'] )   /* or esc_attr / wp_kses_post depending on context */
                         value="<?php echo esc_attr( isset( $_POST['billing_vat_company'] ) ? sanitize_text_field( wp_unslash( $_POST['billing_vat_company'] ) ) : '' ); ?>"
```

### ⚫ XSS — `views/frontend/elements/vat.php:254` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/frontend/elements/vat.php
+++ b/views/frontend/elements/vat.php
@@ -254 +254 @@
+                        // FIX: esc_html( $_POST['billing_vat_tax_code'] )   /* or esc_attr / wp_kses_post depending on context */
                         value="<?php echo esc_attr( isset( $_POST['billing_vat_tax_code'] ) ? sanitize_text_field( wp_unslash( $_POST['billing_vat_tax_code'] ) ) : '' ); ?>"
```

### ⚫ XSS — `views/frontend/elements/vat.php:271` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/frontend/elements/vat.php
+++ b/views/frontend/elements/vat.php
@@ -271 +271 @@
+                            // FIX: esc_html( $_POST['billing_vat_company_address'] )   /* or esc_attr / wp_kses_post depending on context */
                             value="<?php echo esc_attr( isset( $_POST['billing_vat_company_address'] ) ? sanitize_text_field( wp_unslash( $_POST['billing_vat_company_address'] ) ) : '' ); ?>"
```

---

```
======================================
Round Summary

Target:          wp-helper-lite
Version:         4.7.5
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      15  FalsePositives(x-verified): 7
Root Cause:      require( $this->pathViewPages . $tpl_file );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

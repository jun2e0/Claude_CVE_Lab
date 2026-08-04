# Vulnerability Scan Report — `better-payment` v2.3.1

- Generated: 2026-08-04 02:22:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `adebd4880627669076e55f6d1410ee31536023c02e45249945aeb5a9fdc0c0a8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 5 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `includes/Admin/Settings.php:217` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Settings.php
+++ b/includes/Admin/Settings.php
@@ -217 +217 @@
+// FIX: json_decode($bp_admin_transaction_form_fields) OR unserialize($bp_admin_transaction_form_fields, ['allowed_classes' => false])
 $bp_admin_transaction_form_fields = is_object($bp_admin_transaction) && isset($bp_admin_transaction) ? maybe_unserialize($bp_admin_transaction->form_fields_info) : [];
```

### 🟡 LFI — `includes/Admin/Settings.php:228` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Settings.php
+++ b/includes/Admin/Settings.php
@@ -228 +228 @@
+// FIX: use an allowlist; validate_file($template) and restrict to a known base dir
 include_once BETTER_PAYMENT_ADMIN_VIEWS_PATH . '/' . "$template.php";
```

### 🟡 SSRF — `includes/Blocks/BlockActions.php:593` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Blocks/BlockActions.php
+++ b/includes/Blocks/BlockActions.php
@@ -593 +593 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_post(
```

### 🟡 SSRF — `includes/Blocks/BlockActions.php:765` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Blocks/BlockActions.php
+++ b/includes/Blocks/BlockActions.php
@@ -765 +765 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_post(
```

### 🟡 DESERIALIZE — `includes/Classes/Handler.php:530` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Classes/Handler.php
+++ b/includes/Classes/Handler.php
@@ -530 +530 @@
+// FIX: json_decode($form_fields_info) OR unserialize($form_fields_info, ['allowed_classes' => false])
 $form_fields_info = maybe_unserialize($results->form_fields_info);
```

### 🟢 DESERIALIZE — `includes/API/AdminAPI.php:441` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $request)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/API/AdminAPI.php
+++ b/includes/API/AdminAPI.php
@@ -441 +441 @@
+// FIX: json_decode($transaction) OR unserialize($transaction, ['allowed_classes' => false])
 $transaction->form_fields_info = maybe_unserialize($transaction->form_fields_info);
```

### 🟢 XSS — `includes/Campaign/Services/RendererService.php:1356` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $layout_data/$meta_input)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/Campaign/Services/RendererService.php
+++ b/includes/Campaign/Services/RendererService.php
@@ -1356 +1356 @@
+// FIX: esc_html( $element )   /* or esc_attr / wp_kses_post depending on context */
 echo self::render_element( $element, $campaign_id, $post, $meta, $stats, true ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🔵 RCE — `includes/Campaign/MetaBox.php:66` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Campaign/MetaBox.php
+++ b/includes/Campaign/MetaBox.php
@@ -66 +66 @@
+            // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
             $value = is_callable( $sanitize ) ? call_user_func( $sanitize, $value ) : $value;
```

### 🔵 OPTIONS_WRITE — `includes/Classes/Plugin_Usage_Tracker.php:740` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Classes/Plugin_Usage_Tracker.php
+++ b/includes/Classes/Plugin_Usage_Tracker.php
@@ -740 +740 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('wpins_deactivation_reason_' . $this->plugin_name, $values);
```

### ⚪ RCE — `includes/Campaign/MetaBox.php:85` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Campaign/MetaBox.php
+++ b/includes/Campaign/MetaBox.php
@@ -85 +85 @@
+                // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
                 $value = is_callable( $sanitize ) ? call_user_func( $sanitize, $raw ) : sanitize_text_field( $raw );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Classes/Actions.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:better_payment_stripe_get_token`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler better_payment_stripe_get_token() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['better-payment'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Classes/Actions.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:better_payment_paystack_get_token`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler better_payment_paystack_get_token() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['better-payment'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Classes/Actions.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-admin-post:paypal_form_handle`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-admin-post handler paypal_form_handle() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['better-payment-paypal'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/Classes/Handler.php:372` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/Classes/Handler.php
+++ b/includes/Classes/Handler.php
@@ -372 +372 @@
+        // FIX: use an allowlist; validate_file($raw_post) and restrict to a known base dir
         $raw_post = file_get_contents( 'php://input' );
```

### ⚫ XSS — `includes/Classes/Handler.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Classes/Handler.php
+++ b/includes/Classes/Handler.php
@@ -47 +47 @@
+        // FIX: esc_html( $return_url )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="return" value="<?php echo esc_url( $return_url ); ?>">
```

### ⚫ XSS — `includes/Classes/Handler.php:226` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Classes/Handler.php
+++ b/includes/Classes/Handler.php
@@ -226 +226 @@
+                     // FIX: esc_html( $return_url )   /* or esc_attr / wp_kses_post depending on context */
                      data-return-url="<?php echo esc_url( $return_url ); ?>">
```

### ⚫ LFI — `includes/Traits/ElementorHelper.php:120` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Traits/ElementorHelper.php
+++ b/includes/Traits/ElementorHelper.php
@@ -120 +120 @@
+                // FIX: use an allowlist; validate_file($post_info) and restrict to a known base dir
                 $post_info = get_posts( [ 'post_type' => sanitize_text_field( $_POST['post_type'] ), 'include' => implode( ',', $ids ) ] );
```

---

```
======================================
Round Summary

Target:          better-payment
Version:         2.3.1
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      13  FalsePositives(x-verified): 4
Root Cause:      $bp_admin_transaction_form_fields = is_object($bp_admin_transaction) && isset($b
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

# Vulnerability Scan Report — `pronamic-ideal` v10.1.0

- Generated: 2026-07-29 01:32:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0474d6f869477464b8ad0f18e806a3ae6f8cb90310f992b8614166983d29cd5e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 38 |
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `admin/page-about.php:84` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/page-about.php
+++ b/admin/page-about.php
@@ -84 +84 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 include $file;
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-customer.php:120` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-customer.php
+++ b/packages/wp-pay-gateways/mollie/views/page-customer.php
@@ -120 +120 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo \wp_kses(
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-customer.php:142` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-customer.php
+++ b/packages/wp-pay-gateways/mollie/views/page-customer.php
@@ -142 +142 @@
+// FIX: esc_html( $mollie_customer_data )   /* or esc_attr / wp_kses_post depending on context */
 <code><?php echo \esc_html( $mollie_customer_data->id ); ?></code>
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-customer.php:154` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-customer.php
+++ b/packages/wp-pay-gateways/mollie/views/page-customer.php
@@ -154 +154 @@
+// FIX: esc_html( $mollie_customer_data )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo \esc_html( $mollie_customer_data->name ); ?>
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-customer.php:248` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-customer.php
+++ b/packages/wp-pay-gateways/mollie/views/page-customer.php
@@ -248 +248 @@
+// FIX: esc_html( $mandate )   /* or esc_attr / wp_kses_post depending on context */
 <code><?php echo \esc_html( $mandate->id ); ?></code>
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-customer.php:263` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-customer.php
+++ b/packages/wp-pay-gateways/mollie/views/page-customer.php
@@ -263 +263 @@
+// FIX: esc_html( $mandate )   /* or esc_attr / wp_kses_post depending on context */
 echo \esc_html( $mandate->mode );
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-customer.php:283` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-customer.php
+++ b/packages/wp-pay-gateways/mollie/views/page-customer.php
@@ -283 +283 @@
+// FIX: esc_html( $mandate )   /* or esc_attr / wp_kses_post depending on context */
 echo \esc_html( $mandate->status );
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-customer.php:303` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-customer.php
+++ b/packages/wp-pay-gateways/mollie/views/page-customer.php
@@ -303 +303 @@
+// FIX: esc_html( $mandate )   /* or esc_attr / wp_kses_post depending on context */
 echo \esc_html( $mandate->method );
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-customer.php:322` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-customer.php
+++ b/packages/wp-pay-gateways/mollie/views/page-customer.php
@@ -322 +322 @@
+// FIX: esc_html( $mandate )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo \esc_html( $mandate->details->cardHolder ); ?>
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-customer.php:331` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-customer.php
+++ b/packages/wp-pay-gateways/mollie/views/page-customer.php
@@ -331 +331 @@
+// FIX: esc_html( $mandate )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo \esc_html( $mandate->details->cardNumber ); ?>
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-customer.php:340` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-customer.php
+++ b/packages/wp-pay-gateways/mollie/views/page-customer.php
@@ -340 +340 @@
+// FIX: esc_html( $mandate )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo \esc_html( $mandate->details->cardLabel ); ?>
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-customer.php:349` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-customer.php
+++ b/packages/wp-pay-gateways/mollie/views/page-customer.php
@@ -349 +349 @@
+// FIX: esc_html( $mandate )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo \esc_html( $mandate->details->cardFingerprint ); ?>
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-customer.php:358` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-customer.php
+++ b/packages/wp-pay-gateways/mollie/views/page-customer.php
@@ -358 +358 @@
+// FIX: esc_html( $mandate )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo \esc_html( $mandate->details->cardExpiryDate ); ?>
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-customer.php:374` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-customer.php
+++ b/packages/wp-pay-gateways/mollie/views/page-customer.php
@@ -374 +374 @@
+// FIX: esc_html( $mandate )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo \esc_html( $mandate->details->consumerName ); ?>
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-customer.php:383` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-customer.php
+++ b/packages/wp-pay-gateways/mollie/views/page-customer.php
@@ -383 +383 @@
+// FIX: esc_html( $mandate )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo \esc_html( $mandate->details->consumerAccount ); ?>
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-customer.php:392` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-customer.php
+++ b/packages/wp-pay-gateways/mollie/views/page-customer.php
@@ -392 +392 @@
+// FIX: esc_html( $mandate )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo \esc_html( $mandate->details->consumerBic ); ?>
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-customer.php:402` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-customer.php
+++ b/packages/wp-pay-gateways/mollie/views/page-customer.php
@@ -402 +402 @@
+// FIX: esc_html( $mandate )   /* or esc_attr / wp_kses_post depending on context */
 <pre><?php echo \esc_html( (string) \wp_json_encode( $mandate->details, \JSON_PRETTY_PRINT ) ); ?></pre>
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-customer.php:414` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-customer.php
+++ b/packages/wp-pay-gateways/mollie/views/page-customer.php
@@ -414 +414 @@
+// FIX: esc_html( $mandate )   /* or esc_attr / wp_kses_post depending on context */
 echo \esc_html( $mandate->mandateReference );
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-customer.php:424` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-customer.php
+++ b/packages/wp-pay-gateways/mollie/views/page-customer.php
@@ -424 +424 @@
+// FIX: esc_html( $signature_date )   /* or esc_attr / wp_kses_post depending on context */
 echo \esc_html( $signature_date->format( 'd-m-Y' ) );
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-customer.php:434` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-customer.php
+++ b/packages/wp-pay-gateways/mollie/views/page-customer.php
@@ -434 +434 @@
+// FIX: esc_html( $created_on )   /* or esc_attr / wp_kses_post depending on context */
 echo \esc_html( $created_on->format( 'd-m-Y H:i:s' ) );
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-customer.php:468` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-customer.php
+++ b/packages/wp-pay-gateways/mollie/views/page-customer.php
@@ -468 +468 @@
+// FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
 <code><?php echo \esc_html( $user->ID ); ?></code>
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-customer.php:482` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-customer.php
+++ b/packages/wp-pay-gateways/mollie/views/page-customer.php
@@ -482 +482 @@
+// FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo \esc_html( $user->display_name ); ?>
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-mandate.php:73` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-mandate.php
+++ b/packages/wp-pay-gateways/mollie/views/page-mandate.php
@@ -73 +73 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo \wp_kses(
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-mandate.php:95` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-mandate.php
+++ b/packages/wp-pay-gateways/mollie/views/page-mandate.php
@@ -95 +95 @@
+// FIX: esc_html( $mollie_customer_id )   /* or esc_attr / wp_kses_post depending on context */
 <code><?php echo \esc_html( $mollie_customer_id ); ?></code>
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-mandate.php:101` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-mandate.php
+++ b/packages/wp-pay-gateways/mollie/views/page-mandate.php
@@ -101 +101 @@
+// FIX: esc_html( $mollie_mandate_id )   /* or esc_attr / wp_kses_post depending on context */
 <code><?php echo \esc_html( $mollie_mandate_id ); ?></code>
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-mandate.php:139` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-mandate.php
+++ b/packages/wp-pay-gateways/mollie/views/page-mandate.php
@@ -139 +139 @@
+// FIX: esc_html( $mollie_mandate )   /* or esc_attr / wp_kses_post depending on context */
 echo \esc_html( $mollie_mandate->mode );
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-mandate.php:162` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-mandate.php
+++ b/packages/wp-pay-gateways/mollie/views/page-mandate.php
@@ -162 +162 @@
+// FIX: esc_html( $mollie_mandate )   /* or esc_attr / wp_kses_post depending on context */
 echo \esc_html( $mollie_mandate->status );
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-mandate.php:185` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-mandate.php
+++ b/packages/wp-pay-gateways/mollie/views/page-mandate.php
@@ -185 +185 @@
+// FIX: esc_html( $mollie_mandate )   /* or esc_attr / wp_kses_post depending on context */
 echo \esc_html( $mollie_mandate->method );
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-mandate.php:195` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-mandate.php
+++ b/packages/wp-pay-gateways/mollie/views/page-mandate.php
@@ -195 +195 @@
+// FIX: esc_html( $mollie_mandate )   /* or esc_attr / wp_kses_post depending on context */
 <pre><?php echo \esc_html( \wp_json_encode( $mollie_mandate->details, \JSON_PRETTY_PRINT ) ); ?></pre>
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-mandate.php:208` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-mandate.php
+++ b/packages/wp-pay-gateways/mollie/views/page-mandate.php
@@ -208 +208 @@
+// FIX: esc_html( $object_access )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo \esc_html( $object_access->get_optional( 'mandateReference' ) ); ?>
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-mandate.php:214` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-mandate.php
+++ b/packages/wp-pay-gateways/mollie/views/page-mandate.php
@@ -214 +214 @@
+// FIX: esc_html( $object_access )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo \esc_html( $object_access->get_optional( 'signatureDate' ) ); ?>
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-mandate.php:220` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-mandate.php
+++ b/packages/wp-pay-gateways/mollie/views/page-mandate.php
@@ -220 +220 @@
+// FIX: esc_html( $object_access )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo \esc_html( $object_access->get_optional( 'createdAt' ) ); ?>
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-payment.php:70` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-payment.php
+++ b/packages/wp-pay-gateways/mollie/views/page-payment.php
@@ -70 +70 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo \wp_kses(
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-payment.php:92` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-payment.php
+++ b/packages/wp-pay-gateways/mollie/views/page-payment.php
@@ -92 +92 @@
+// FIX: esc_html( $mollie_payment_id )   /* or esc_attr / wp_kses_post depending on context */
 <code><?php echo \esc_html( $mollie_payment_id ); ?></code>
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-payment.php:165` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-payment.php
+++ b/packages/wp-pay-gateways/mollie/views/page-payment.php
@@ -165 +165 @@
+// FIX: esc_html( $mollie_payment )   /* or esc_attr / wp_kses_post depending on context */
 <code><?php echo \esc_html( $mollie_payment->get_mode() ); ?></code>
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-payment.php:171` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-payment.php
+++ b/packages/wp-pay-gateways/mollie/views/page-payment.php
@@ -171 +171 @@
+// FIX: esc_html( $mollie_payment )   /* or esc_attr / wp_kses_post depending on context */
 <pre style="margin: 0;"><?php echo \esc_html( wp_json_encode( $mollie_payment->get_metadata(), \JSON_PRETTY_PRINT ) ); ?></pre>
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-payment.php:184` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-payment.php
+++ b/packages/wp-pay-gateways/mollie/views/page-payment.php
@@ -184 +184 @@
+// FIX: esc_html( $command_curl )   /* or esc_attr / wp_kses_post depending on context */
 <pre style="margin: 0;"><?php echo \esc_html( $command_curl ); ?></pre>
```

### 🟡 XSS — `packages/wp-pay-gateways/mollie/views/page-payment.php:195` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay-gateways/mollie/views/page-payment.php
+++ b/packages/wp-pay-gateways/mollie/views/page-payment.php
@@ -195 +195 @@
+// FIX: esc_html( $command_httpie )   /* or esc_attr / wp_kses_post depending on context */
 <pre style="margin: 0;"><?php echo \esc_html( $command_httpie ); ?></pre>
```

### 🟢 OPEN_REDIRECT — `packages/wp-pay/core/src/Plugin.php:403` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [interprocedural (param $payment/$response)]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay/core/src/Plugin.php
+++ b/packages/wp-pay/core/src/Plugin.php
@@ -403 +403 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 wp_redirect( $url );
```

---

```
======================================
Round Summary

Target:          pronamic-ideal
Version:         10.1.0
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      39  FalsePositives(x-verified): 0
Root Cause:      include $file;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

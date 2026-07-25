# Vulnerability Scan Report — `multiparcels-shipping-for-woocommerce` v1.30.36

- Generated: 2026-07-25 09:54:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a9e1dc27787cdf9f6008844bab9fcc4ee060301e44521a0ae2cac6964980cd1f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 3 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 XSS — `multiparcels-shipping-for-woocommerce.php:309` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/multiparcels-shipping-for-woocommerce.php
+++ b/multiparcels-shipping-for-woocommerce.php
@@ -309 +309 @@
+            // FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
             error_log(print_r($data, true));
```

### 🟡 XSS — `includes/class-mp-woocommerce-order-shipping.php:1` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-mp-woocommerce-order-shipping.php
+++ b/includes/class-mp-woocommerce-order-shipping.php
@@ -1 +1 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <?php
```

### 🔵 OPEN_REDIRECT — `includes/class-mp-mass-shipping.php:105` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-mp-mass-shipping.php
+++ b/includes/class-mp-mass-shipping.php
@@ -105 +105 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $shipping_id, home_url() ) )
             wp_redirect( MP_Amazing_shipping::link() . '&start=' . $shipping_id );
```

### 🔵 XSS — `includes/class-mp-woocommerce-order-shipping.php:473` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-mp-woocommerce-order-shipping.php
+++ b/includes/class-mp-woocommerce-order-shipping.php
@@ -473 +473 @@
+                // FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
                 echo sprintf("<a href='%s' class='button button-primary'>%s</a>", $url, __('Remove pickup point',
```

### 🔵 XSS — `includes/class-mp-woocommerce-order-shipping.php:4270` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-mp-woocommerce-order-shipping.php
+++ b/includes/class-mp-woocommerce-order-shipping.php
@@ -4270 +4270 @@
+            // FIX: esc_html( $validation_errors )   /* or esc_attr / wp_kses_post depending on context */
             echo self::parse_validation_errors($validation_errors);
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/class-mp-woocommerce-order-shipping.php:1958` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-mp-woocommerce-order-shipping.php
+++ b/includes/class-mp-woocommerce-order-shipping.php
@@ -1958 +1958 @@
+                        // FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
                         wp_redirect(admin_url($url));
```

### ⚫ OPEN_REDIRECT — `includes/class-mp-woocommerce-order-shipping.php:1963` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-mp-woocommerce-order-shipping.php
+++ b/includes/class-mp-woocommerce-order-shipping.php
@@ -1963 +1963 @@
+                        // FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
                         wp_redirect(admin_url($url));
```

### ⚫ OPEN_REDIRECT — `includes/class-mp-woocommerce-order-shipping.php:1969` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-mp-woocommerce-order-shipping.php
+++ b/includes/class-mp-woocommerce-order-shipping.php
@@ -1969 +1969 @@
+                    // FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
                     wp_redirect(admin_url($url));
```

### ⚫ OPEN_REDIRECT — `includes/class-mp-woocommerce-order-shipping.php:2825` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-mp-woocommerce-order-shipping.php
+++ b/includes/class-mp-woocommerce-order-shipping.php
@@ -2825 +2825 @@
+                            // FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
                             wp_redirect(admin_url($url));
```

### ⚫ OPEN_REDIRECT — `includes/class-mp-woocommerce-order-shipping.php:2877` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-mp-woocommerce-order-shipping.php
+++ b/includes/class-mp-woocommerce-order-shipping.php
@@ -2877 +2877 @@
+                    // FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
                     wp_redirect(admin_url($url));
```

### ⚫ OPEN_REDIRECT — `includes/class-mp-woocommerce-order-shipping.php:2947` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-mp-woocommerce-order-shipping.php
+++ b/includes/class-mp-woocommerce-order-shipping.php
@@ -2947 +2947 @@
+                    // FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
                     wp_redirect(admin_url($url));
```

---

```
======================================
Round Summary

Target:          multiparcels-shipping-for-woocommerce
Version:         1.30.36
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 6
Root Cause:      error_log(print_r($data, true));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

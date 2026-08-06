# Vulnerability Scan Report — `gift-up` v3.2.1

- Generated: 2026-08-06 06:49:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9ed918a6e566db580fda88b0d32621d98f397f3e6edb44147d55a9f4036d9ce1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🔵 HEADER_INJECTION — `includes/class-giftup-settings.php:280` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches setcookie, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-giftup-settings.php
+++ b/includes/class-giftup-settings.php
@@ -280 +280 @@
+            // FIX: strip CR/LF and sanitize before header( $val )
             setcookie("giftup_test_mode", $val, time()+(60*60), "/");
```

### ⚪ XSS — `includes/class-giftup-woocommerce.php:255` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-giftup-woocommerce.php
+++ b/includes/class-giftup-woocommerce.php
@@ -255 +255 @@
+                    // FIX: esc_html( $code )   /* or esc_attr / wp_kses_post depending on context */
                     <td class="label">Gift card (<a href="https://giftup.app/orders?search=<?php echo $code; // WPCS: XSS ok. ?>" target="_blank" style="text-transform: uppercase"><?php echo $code; // WPCS: XSS ok. ?></a>):</td>
```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-giftup-diagnostics.php:146` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `view/giftup-cart.php:84` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/giftup-cart.php
+++ b/view/giftup-cart.php
@@ -84 +84 @@
+                           // FIX: esc_html( $incomingcode )   /* or esc_attr / wp_kses_post depending on context */
                            value="<?php echo esc_attr($incomingcode) ?>"
```

### ⚫ XSS — `view/giftup-settings.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/giftup-settings.php
+++ b/view/giftup-settings.php
@@ -34 +34 @@
+            // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
             <form class="form-table" name="giftup_form" id="giftup_general_settings_form" method="POST" action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>">
```

### ⚫ XSS — `view/giftup-settings.php:120` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/giftup-settings.php
+++ b/view/giftup-settings.php
@@ -120 +120 @@
+        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
         <form class="form-table" name="giftup_form" id="giftup_general_settings_form" method="POST" action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>">
```

### ⚫ XSS — `view/giftup-settings.php:146` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/giftup-settings.php
+++ b/view/giftup-settings.php
@@ -146 +146 @@
+            // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
             <form class="form-table" name="giftup_form" method="POST" action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>">
```

### ⚫ XSS — `view/giftup-settings.php:233` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/giftup-settings.php
+++ b/view/giftup-settings.php
@@ -233 +233 @@
+    // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
     <form class="form-table" name="giftup_form" id="giftup_general_settings_form" method="POST" action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>" onsubmit="if (confirm('Disconnect Gift Up from wordpress? This means you\'ll no longer be able to sell gift cards on your website.')) { return true; } else { return false; }">
```

### ⚫ XSS — `view/giftup-settings.php:269` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/giftup-settings.php
+++ b/view/giftup-settings.php
@@ -269 +269 @@
+        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
         <form class="form-table" name="giftup_form" id="giftup_general_settings_form" method="POST" action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>">
```

---

```
======================================
Round Summary

Target:          gift-up
Version:         3.2.1
Finding:         header_injection via setcookie
Status:          inconclusive_authgated
Candidates:      3  FalsePositives(x-verified): 6
Root Cause:      setcookie("giftup_test_mode", $val, time()+(60*60), "/");
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

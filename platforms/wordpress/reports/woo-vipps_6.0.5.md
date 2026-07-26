# Vulnerability Scan Report — `woo-vipps` v6.0.5

- Generated: 2026-07-26 14:05:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3eb34a39bdc00991d8488568f545ec3b9eef07ed5738b45f58f50059d0e7163a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 5 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🔵 XSS — `payment/Vipps.class.php:2026` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/payment/Vipps.class.php
+++ b/payment/Vipps.class.php
@@ -2026 +2026 @@
+            // FIX: esc_html( $method )   /* or esc_attr / wp_kses_post depending on context */
             print __("Payment method", 'woo-vipps') . ":" . $method . "<br>";
```

### ⚪ PATH_TRAVERSAL — `payment/Vipps.class.php:2148` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/payment/Vipps.class.php
+++ b/payment/Vipps.class.php
@@ -2148 +2148 @@
+                    // FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
                     @unlink($path);
```

### ⚪ LFI — `payment/Vipps.class.php:2219` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/payment/Vipps.class.php
+++ b/payment/Vipps.class.php
@@ -2219 +2219 @@
+       // FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
        $handle = fopen($path, 'w+');
```

### ⚪ PATH_TRAVERSAL — `payment/Vipps.class.php:2235` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/payment/Vipps.class.php
+++ b/payment/Vipps.class.php
@@ -2235 +2235 @@
+       // FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
        @unlink($path);
```

### ⚪ XSS — `payment/VippsCheckout.class.php:1095` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/payment/VippsCheckout.class.php
+++ b/payment/VippsCheckout.class.php
@@ -1095 +1095 @@
+                                    // FIX: esc_html( $code )   /* or esc_attr / wp_kses_post depending on context */
                                     <div class="vipps_checkout_widget_coupon_active_code_box" id="vipps_checkout_widget_coupon_active_code_<?php echo $code;?>">
```

### ⚪ XSS — `payment/VippsCheckout.class.php:1096` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/payment/VippsCheckout.class.php
+++ b/payment/VippsCheckout.class.php
@@ -1096 +1096 @@
+                                        // FIX: esc_html( $code )   /* or esc_attr / wp_kses_post depending on context */
                                         <span class="vipps_checkout_widget_coupon_active_code"><?php echo $code;?></span>
```

## Cross-verified false positives

### ⚫ LFI — `payment/Vipps.class.php:2764` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/payment/Vipps.class.php
+++ b/payment/Vipps.class.php
@@ -2764 +2764 @@
+        // FIX: use an allowlist; validate_file($raw_post) and restrict to a known base dir
         $raw_post = @file_get_contents( 'php://input' );
```

### ⚫ LFI — `payment/Vipps.class.php:3116` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/payment/Vipps.class.php
+++ b/payment/Vipps.class.php
@@ -3116 +3116 @@
+        // FIX: use an allowlist; validate_file($raw_post) and restrict to a known base dir
         $raw_post = @file_get_contents( 'php://input' );
```

### ⚫ LFI — `recurring/includes/wc-vipps-recurring.php:957` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/recurring/includes/wc-vipps-recurring.php
+++ b/recurring/includes/wc-vipps-recurring.php
@@ -957 +957 @@
+		// FIX: use an allowlist; validate_file($raw_input) and restrict to a known base dir
 		$raw_input = @file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          woo-vipps
Version:         6.0.5
Finding:         xss via print
Status:          inconclusive_authgated
Candidates:      6  FalsePositives(x-verified): 3
Root Cause:      print __("Payment method", 'woo-vipps') . ":" . $method . "<br>";
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

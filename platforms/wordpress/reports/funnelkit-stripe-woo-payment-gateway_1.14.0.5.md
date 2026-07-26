# Vulnerability Scan Report — `funnelkit-stripe-woo-payment-gateway` v1.14.0.5

- Generated: 2026-07-26 13:16:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `073792e26ef11e39d7bf45079544d06b76e011ea0d38b3e511496371cfd1dcce`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/ajax.php:163` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/ajax.php
+++ b/includes/ajax.php
@@ -163 +163 @@
+		// FIX: esc_html( $str )   /* or esc_attr / wp_kses_post depending on context */
 		$str       = "====Frontend Js Error Log start=== \n\n " . print_r( $_POST, true ) . " \n\n ====End==="; //phpcs:ignore
```

## Cross-verified false positives

### ⚫ LFI — `includes/webhook.php:150` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/webhook.php
+++ b/includes/webhook.php
@@ -150 +150 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = file_get_contents( 'php://input' ); //phpcs:ignore WordPressVIPMinimum.Performance.FetchingRemoteData.FileGetContentsRemoteFile
```

### ⚫ SQLI — `gateways/ach.php:548` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/ach.php
+++ b/gateways/ach.php
@@ -548 +548 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $token_exists )   /* never interpolate raw */
 		$token_exists = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}woocommerce_payment_tokens where token =%s", $payment_method->id ), ARRAY_A );
```

### ⚫ SQLI — `gateways/cashapp.php:488` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/cashapp.php
+++ b/gateways/cashapp.php
@@ -488 +488 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $token_exists )   /* never interpolate raw */
 		$token_exists = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}woocommerce_payment_tokens where token =%s", $payment_method->id ), ARRAY_A );
```

### ⚫ SQLI — `gateways/sepa.php:715` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/gateways/sepa.php
+++ b/gateways/sepa.php
@@ -715 +715 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $token_exists )   /* never interpolate raw */
 		$token_exists = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}woocommerce_payment_tokens where token =%s", $payment_method->id ), ARRAY_A );
```

---

```
======================================
Round Summary

Target:          funnelkit-stripe-woo-payment-gateway
Version:         1.14.0.5
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 4
Root Cause:      $str       = "====Frontend Js Error Log start=== \n\n " . print_r( $_POST, true 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

# Vulnerability Scan Report — `coinpayments-payment-gateway-for-woocommerce` v1.0.18

- Generated: 2026-08-11 04:13:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5e44751cbfb76940332ebd53a1c81c56d4256531e7c963723d8cec2cc94af8a3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `class-wc-gateway-coinpayments.php:437` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/class-wc-gateway-coinpayments.php
+++ b/class-wc-gateway-coinpayments.php
@@ -437 +437 @@
+            // FIX: esc_html( $error_msg )   /* or esc_attr / wp_kses_post depending on context */
             die('IPN Error: ' . $error_msg);
```

### 🟠 XSS — `class-wc-gateway-coinpayments.php:457` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/class-wc-gateway-coinpayments.php
+++ b/class-wc-gateway-coinpayments.php
@@ -457 +457 @@
+                    // FIX: esc_html( $_POST['invoice'] )   /* or esc_attr / wp_kses_post depending on context */
                     die("IPN Error: Could not find order info for order: " . $_POST['invoice']);
```

### ⚪ XSS — `class-wc-gateway-coinpayments.php:359` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/class-wc-gateway-coinpayments.php
+++ b/class-wc-gateway-coinpayments.php
@@ -359 +359 @@
+            // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
             echo $this->generate_coinpayments_form($order);
```

### 🟣 BROKEN_ACCESS_CONTROL — `class-wc-gateway-coinpayments.php:100` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:wc_gateway_coinpayments`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. unauth-wc-api handler check_ipn_response() reads/renders post content or meta (via a helper it calls), writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `class-wc-gateway-coinpayments.php:374` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/class-wc-gateway-coinpayments.php
+++ b/class-wc-gateway-coinpayments.php
@@ -374 +374 @@
+                    // FIX: use an allowlist; validate_file($request) and restrict to a known base dir
                     $request = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          coinpayments-payment-gateway-for-woocommerce
Version:         1.0.18
Finding:         xss via die/exit
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      die('IPN Error: ' . $error_msg);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

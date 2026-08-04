# Vulnerability Scan Report — `senangpay-payment-gateway-for-woocommerce` v3.3.6

- Generated: 2026-08-04 06:44:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `85d8d9e42840cacf736763da4e2c9b67902f86ba71a9aeda54fc217ddfbf9a2d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🟠 AUTH_BYPASS — `src/class-gateway.php:234` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `loose_secret_compare`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches loose_secret_compare with no sanitizer/guard on the path. Dataflow: AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches loose_secret_compare

**Suggested fix (diff):**

```diff
--- a/src/class-gateway.php
+++ b/src/class-gateway.php
@@ -234 +234 @@
+				// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 				if ( $hash_value == $_REQUEST['hash'] ) {
```

### 🟠 OPEN_REDIRECT — `src/class-gateway.php:248` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/src/class-gateway.php
+++ b/src/class-gateway.php
@@ -248 +248 @@
+								// FIX: wp_safe_redirect( wp_validate_redirect( $order, home_url() ) )
 								wp_redirect( $order->get_checkout_order_received_url() );
```

### 🔶 AUTH_BYPASS — `src/class-gateway.php:234` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with == not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with == not hash_equals (HIGH) from REQUEST in check_senangpay_response - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          senangpay-payment-gateway-for-woocommerce
Version:         3.3.6
Finding:         auth_bypass via loose_secret_compare
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      if ( $hash_value == $_REQUEST['hash'] ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

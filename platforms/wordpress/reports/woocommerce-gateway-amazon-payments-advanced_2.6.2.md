# Vulnerability Scan Report — `woocommerce-gateway-amazon-payments-advanced` v2.6.2

- Generated: 2026-07-26 06:01:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `33ded31e6fbb5c85717c2971dc991fb56716462b6ab1480d4a1f59b9d99b20ea`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🔵 LFI — `includes/class-wc-gateway-amazon-payments-advanced-abstract.php:870` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gateway-amazon-payments-advanced-abstract.php
+++ b/includes/class-wc-gateway-amazon-payments-advanced-abstract.php
@@ -870 +870 @@
+				// FIX: use an allowlist; validate_file($ext) and restrict to a known base dir
 				$ext   = $finfo->file( $pem_file['tmp_name'] );
```

### 🔵 LFI — `includes/class-wc-gateway-amazon-payments-advanced-abstract.php:873` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gateway-amazon-payments-advanced-abstract.php
+++ b/includes/class-wc-gateway-amazon-payments-advanced-abstract.php
@@ -873 +873 @@
+					// FIX: use an allowlist; validate_file($private_key) and restrict to a known base dir
 					$private_key = file_get_contents( $pem_file['tmp_name'] );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-wc-amazon-payments-advanced-admin.php:49` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:amazon_pay_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-wc-amazon-payments-advanced-admin.php:50` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:amazon_pay_dismiss_review_prompt`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_review_prompt() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-wc-amazon-payments-advanced-admin.php:56` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:amazon_check_credentials`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_check_credentials() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/class-wc-amazon-payments-advanced-ipn-handler.php:117` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-amazon-payments-advanced-ipn-handler.php
+++ b/includes/class-wc-amazon-payments-advanced-ipn-handler.php
@@ -117 +117 @@
+			// FIX: use an allowlist; validate_file($HTTP_RAW_POST_DATA) and restrict to a known base dir
 			$HTTP_RAW_POST_DATA = file_get_contents( 'php://input' ); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited
```

### ⚫ LFI — `includes/class-wc-amazon-payments-advanced-merchant-onboarding-handler.php:166` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-amazon-payments-advanced-merchant-onboarding-handler.php
+++ b/includes/class-wc-amazon-payments-advanced-merchant-onboarding-handler.php
@@ -166 +166 @@
+			// FIX: use an allowlist; validate_file($HTTP_RAW_POST_DATA) and restrict to a known base dir
 			$HTTP_RAW_POST_DATA = file_get_contents( 'php://input' ); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited
```

### ⚫ XSS — `includes/legacy/class-wc-gateway-amazon-payments-advanced-subscriptions-legacy.php:754` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/legacy/class-wc-gateway-amazon-payments-advanced-subscriptions-legacy.php
+++ b/includes/legacy/class-wc-gateway-amazon-payments-advanced-subscriptions-legacy.php
@@ -754 +754 @@
+		// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 		echo sprintf( esc_html__( 'Billing Agreement %1$s is <strong>%2$s</strong>.', 'woocommerce-gateway-amazon-payments-advanced' ), esc_html( $amazon_billing_agreement_id ), esc_html( $amazon_billing_agreement_state ) );
```

---

```
======================================
Round Summary

Target:          woocommerce-gateway-amazon-payments-advanced
Version:         2.6.2
Finding:         lfi via file
Status:          inconclusive_authgated
Candidates:      5  FalsePositives(x-verified): 3
Root Cause:      $ext   = $finfo->file( $pem_file['tmp_name'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

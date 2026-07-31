# Vulnerability Scan Report — `sumup-payment-gateway-for-woocommerce` v2.17.1

- Generated: 2026-07-31 15:52:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fbd8fa3e7346ddcc7ba281a8d283ae192226b34cc7c0cf44cefb008c890abf86`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/class-wc-sumup-gateway.php:2337` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-sumup-gateway.php
+++ b/includes/class-wc-sumup-gateway.php
@@ -2337 +2337 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->print_error_message($order_access['error']);
```

## Cross-verified false positives

### ⚫ LFI — `includes/api/handlers/class-sumup-connect-website-handler.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/api/handlers/class-sumup-connect-website-handler.php
+++ b/includes/api/handlers/class-sumup-connect-website-handler.php
@@ -37 +37 @@
+		// FIX: use an allowlist; validate_file($json_data) and restrict to a known base dir
 		$json_data = file_get_contents('php://input');
```

### ⚫ LFI — `includes/api/handlers/class-sumup-create-checkout.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/api/handlers/class-sumup-create-checkout.php
+++ b/includes/api/handlers/class-sumup-create-checkout.php
@@ -34 +34 @@
+		// FIX: use an allowlist; validate_file($json_data) and restrict to a known base dir
 		$json_data = file_get_contents('php://input');
```

### ⚫ LFI — `includes/api/handlers/class-sumup-store-payment-instructions.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/api/handlers/class-sumup-store-payment-instructions.php
+++ b/includes/api/handlers/class-sumup-store-payment-instructions.php
@@ -34 +34 @@
+		// FIX: use an allowlist; validate_file($json_data) and restrict to a known base dir
 		$json_data = file_get_contents('php://input');
```

### ⚫ LFI — `includes/api/handlers/class-sumup-validate-redirect.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/api/handlers/class-sumup-validate-redirect.php
+++ b/includes/api/handlers/class-sumup-validate-redirect.php
@@ -33 +33 @@
+		// FIX: use an allowlist; validate_file($json_data) and restrict to a known base dir
 		$json_data = file_get_contents('php://input');
```

### ⚫ LFI — `includes/class-wc-sumup-gateway.php:434` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-sumup-gateway.php
+++ b/includes/class-wc-sumup-gateway.php
@@ -434 +434 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          sumup-payment-gateway-for-woocommerce
Version:         2.17.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 5
Root Cause:      echo $this->print_error_message($order_access['error']);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

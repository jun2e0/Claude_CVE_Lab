# Vulnerability Scan Report — `paypal-brasil-para-woocommerce` v1.7.3

- Generated: 2026-07-26 03:29:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `078693b0b17b8c2b6a12e40ceae9a4e6194e472199efb66369af95fc42840d29`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 9 |

## Findings (candidates / confirmed)

### 🟠 RCE — `includes/handlers/class-paypal-brasil-handler.php:67` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/handlers/class-paypal-brasil-handler.php
+++ b/includes/handlers/class-paypal-brasil-handler.php
@@ -67 +67 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $handlers[ $action ] ) + allowlist
 		call_user_func( $handlers[ $action ]['callback'] );
```

## Cross-verified false positives

### ⚫ LFI — `includes/handlers/abstratct-class-paypal-brasil-api-handler.php:97` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/handlers/abstratct-class-paypal-brasil-api-handler.php
+++ b/includes/handlers/abstratct-class-paypal-brasil-api-handler.php
@@ -97 +97 @@
+		// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 		return json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `includes/handlers/api/class-paypal-brasil-api-banner-notification.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/handlers/api/class-paypal-brasil-api-banner-notification.php
+++ b/includes/handlers/api/class-paypal-brasil-api-banner-notification.php
@@ -35 +35 @@
+            // FIX: use an allowlist; validate_file($json_data) and restrict to a known base dir
             $json_data = file_get_contents('php://input');
```

### ⚫ LFI — `includes/handlers/api/class-paypal-brasil-api-bcdc-checkout-activate.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/handlers/api/class-paypal-brasil-api-bcdc-checkout-activate.php
+++ b/includes/handlers/api/class-paypal-brasil-api-bcdc-checkout-activate.php
@@ -35 +35 @@
+            // FIX: use an allowlist; validate_file($json_data) and restrict to a known base dir
             $json_data = file_get_contents('php://input');
```

### ⚫ LFI — `includes/handlers/api/class-paypal-brasil-api-bcdc-notification.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/handlers/api/class-paypal-brasil-api-bcdc-notification.php
+++ b/includes/handlers/api/class-paypal-brasil-api-bcdc-notification.php
@@ -35 +35 @@
+            // FIX: use an allowlist; validate_file($json_data) and restrict to a known base dir
             $json_data = file_get_contents('php://input');
```

### ⚫ LFI — `includes/handlers/api/class-paypal-brasil-api-pplus-deactivate.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/handlers/api/class-paypal-brasil-api-pplus-deactivate.php
+++ b/includes/handlers/api/class-paypal-brasil-api-pplus-deactivate.php
@@ -35 +35 @@
+            // FIX: use an allowlist; validate_file($json_data) and restrict to a known base dir
             $json_data = file_get_contents('php://input');
```

### ⚫ LFI — `includes/handlers/api/class-paypal-brasil-api-ppp-activate.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/handlers/api/class-paypal-brasil-api-ppp-activate.php
+++ b/includes/handlers/api/class-paypal-brasil-api-ppp-activate.php
@@ -39 +39 @@
+            // FIX: use an allowlist; validate_file($json_data) and restrict to a known base dir
             $json_data = file_get_contents('php://input');
```

### ⚫ LFI — `includes/handlers/api/class-paypal-brasil-bcdc-activate.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/handlers/api/class-paypal-brasil-bcdc-activate.php
+++ b/includes/handlers/api/class-paypal-brasil-bcdc-activate.php
@@ -36 +36 @@
+            // FIX: use an allowlist; validate_file($json_data) and restrict to a known base dir
             $json_data = file_get_contents('php://input');
```

### ⚫ LFI — `includes/payment-methods/abstract-class-paypal-brasil-gateway.php:57` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/payment-methods/abstract-class-paypal-brasil-gateway.php
+++ b/includes/payment-methods/abstract-class-paypal-brasil-gateway.php
@@ -57 +57 @@
+			// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 			return file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/payment-methods/abstract-class-paypal-brasil-gateway.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/payment-methods/abstract-class-paypal-brasil-gateway.php
+++ b/includes/payment-methods/abstract-class-paypal-brasil-gateway.php
@@ -63 +63 @@
+			// FIX: use an allowlist; validate_file($HTTP_RAW_POST_DATA) and restrict to a known base dir
 			$HTTP_RAW_POST_DATA = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          paypal-brasil-para-woocommerce
Version:         1.7.3
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 9
Root Cause:      call_user_func( $handlers[ $action ]['callback'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

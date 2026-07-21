# Vulnerability Scan Report — `fluent-cart` v1.5.5

- Generated: 2026-07-20 16:37:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `953bfc823484ade484d08b2bbdf6a26839ff69d641058a44a40f824c904fecd4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 4 |

## Cross-verified false positives

### ⚫ LFI — `app/Modules/PaymentMethods/AirwallexGateway/Airwallex.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/Modules/PaymentMethods/AirwallexGateway/Airwallex.php
+++ b/app/Modules/PaymentMethods/AirwallexGateway/Airwallex.php
@@ -59 +59 @@
+        // FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
         $payload = json_decode(file_get_contents('php://input'), true); // will get from request after verification
```

### ⚫ LFI — `app/Modules/PaymentMethods/PayPalGateway/IPN.php:377` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/Modules/PaymentMethods/PayPalGateway/IPN.php
+++ b/app/Modules/PaymentMethods/PayPalGateway/IPN.php
@@ -377 +377 @@
+        // FIX: use an allowlist; validate_file($webhookEvent) and restrict to a known base dir
         $webhookEvent = json_decode(file_get_contents('php://input'));
```

### ⚫ LFI — `app/Modules/PaymentMethods/PayPalGateway/IPN.php:419` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/Modules/PaymentMethods/PayPalGateway/IPN.php
+++ b/app/Modules/PaymentMethods/PayPalGateway/IPN.php
@@ -419 +419 @@
+        // FIX: use an allowlist; validate_file($post_data) and restrict to a known base dir
         $post_data = file_get_contents('php://input');
```

### ⚫ LFI — `app/Modules/PaymentMethods/StripeGateway/API/API.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/Modules/PaymentMethods/StripeGateway/API/API.php
+++ b/app/Modules/PaymentMethods/StripeGateway/API/API.php
@@ -104 +104 @@
+        // FIX: use an allowlist; validate_file($rawPayload) and restrict to a known base dir
         $rawPayload = @file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          fluent-cart
Version:         1.5.5
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 4
Root Cause:      -
Knowledge:       findings/failed.json updated
Next Step:       no candidates; move on
======================================
```

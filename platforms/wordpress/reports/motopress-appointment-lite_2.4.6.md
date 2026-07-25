# Vulnerability Scan Report — `motopress-appointment-lite` v2.4.6

- Generated: 2026-07-25 02:57:05Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `b20ee76667a7712361e2fb1f3901bd00eda93cbdfd184cd6e96820bacfcbd9e7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ LFI — `includes/payments/gateways/webhooks/PayPalWebhookListener.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/payments/gateways/webhooks/PayPalWebhookListener.php
+++ b/includes/payments/gateways/webhooks/PayPalWebhookListener.php
@@ -31 +31 @@
+		// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 		return @file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/payments/gateways/webhooks/StripeWebhooksListener.php:77` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/payments/gateways/webhooks/StripeWebhooksListener.php
+++ b/includes/payments/gateways/webhooks/StripeWebhooksListener.php
@@ -77 +77 @@
+		// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 		return @file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          motopress-appointment-lite
Version:         2.4.6
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```

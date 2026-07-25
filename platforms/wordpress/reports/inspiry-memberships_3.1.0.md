# Vulnerability Scan Report — `inspiry-memberships` v3.1.0

- Generated: 2026-07-25 02:23:18Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `3f080a96d32727ec76d72a1c0388a7f11b97c3f11cf0e9fe5cb07012609d4281`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ LFI — `resources/payment-handler/class-paypal-payment-handler.php:660` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/resources/payment-handler/class-paypal-payment-handler.php
+++ b/resources/payment-handler/class-paypal-payment-handler.php
@@ -660 +660 @@
+				// FIX: use an allowlist; validate_file($raw_post_data) and restrict to a known base dir
 				$raw_post_data  = file_get_contents( 'php://input' );
```

### ⚫ LFI — `resources/payment-handler/class-stripe-payment-handler.php:554` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/resources/payment-handler/class-stripe-payment-handler.php
+++ b/resources/payment-handler/class-stripe-payment-handler.php
@@ -554 +554 @@
+				// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 				$input      = @file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          inspiry-memberships
Version:         3.1.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```

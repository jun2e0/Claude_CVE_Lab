# Vulnerability Scan Report — `zarinpal-woocommerce-payment-gateway` v5.1.1

- Generated: 2026-07-23 03:25:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `82eede70a9c3e1fd1f49c401560ee29b0fa3b20e39c8a4b5faf6b59ca27821ad`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `class-wc-gateway-zarinpal.php:612` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/class-wc-gateway-zarinpal.php
+++ b/class-wc-gateway-zarinpal.php
@@ -612 +612 @@
+                                // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
                                 $input = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          zarinpal-woocommerce-payment-gateway
Version:         5.1.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```

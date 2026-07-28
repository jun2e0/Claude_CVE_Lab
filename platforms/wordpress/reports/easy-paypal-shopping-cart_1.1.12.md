# Vulnerability Scan Report — `easy-paypal-shopping-cart` v1.1.12

- Generated: 2026-07-28 05:08:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `28abae4bf23f526eb473f6c461c10248e71ec76308f2fd3b27e6c62f32563f56`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `easy-paypal-shopping-cart.php:262` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/easy-paypal-shopping-cart.php
+++ b/easy-paypal-shopping-cart.php
@@ -262 +262 @@
+	// FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
 	echo "<form method='post' action='".esc_attr($_SERVER["REQUEST_URI"])."'>";
```

---

```
======================================
Round Summary

Target:          easy-paypal-shopping-cart
Version:         1.1.12
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```

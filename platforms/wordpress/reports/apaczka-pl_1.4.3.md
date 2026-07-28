# Vulnerability Scan Report — `apaczka-pl` v1.4.3

- Generated: 2026-07-28 01:49:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2a7a118e3b973dd646dfc6656e1ee914a00091e5c3944df9c28f8560879325b2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `src/Shipping_Method_Apaczka.php:937` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Shipping_Method_Apaczka.php
+++ b/src/Shipping_Method_Apaczka.php
@@ -937 +937 @@
+// FIX: json_decode($_apaczka) OR unserialize($_apaczka, ['allowed_classes' => false])
 $_apaczka = unserialize( $apaczka_wc_order_data_raw );
```

### 🟡 DESERIALIZE — `src/Shipping_Method_Apaczka.php:976` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Shipping_Method_Apaczka.php
+++ b/src/Shipping_Method_Apaczka.php
@@ -976 +976 @@
+// FIX: json_decode($_apaczka) OR unserialize($_apaczka, ['allowed_classes' => false])
 $_apaczka = unserialize( $apaczka_wc_order_data_raw );
```

---

```
======================================
Round Summary

Target:          apaczka-pl
Version:         1.4.3
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $_apaczka = unserialize( $apaczka_wc_order_data_raw );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

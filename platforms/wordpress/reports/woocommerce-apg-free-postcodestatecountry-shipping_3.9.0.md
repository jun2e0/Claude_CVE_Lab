# Vulnerability Scan Report — `woocommerce-apg-free-postcodestatecountry-shipping` v3.9.0

- Generated: 2026-07-27 13:23:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9a6eb7e1c455218289fccd4e86b725f32c3a4df844031962a66d7a31957e99c9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `includes/admin/funciones.php:315` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/funciones.php
+++ b/includes/admin/funciones.php
@@ -315 +315 @@
+// FIX: json_decode($apg_free_shipping_settings) OR unserialize($apg_free_shipping_settings, ['allowed_classes' => false])
 $apg_free_shipping_settings = is_array( $opcion ) ? $opcion : maybe_unserialize( $opcion );
```

---

```
======================================
Round Summary

Target:          woocommerce-apg-free-postcodestatecountry-shipping
Version:         3.9.0
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $apg_free_shipping_settings = is_array( $opcion ) ? $opcion : maybe_unserialize(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

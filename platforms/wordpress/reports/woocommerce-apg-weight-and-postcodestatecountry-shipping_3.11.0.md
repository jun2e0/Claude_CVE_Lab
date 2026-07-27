# Vulnerability Scan Report — `woocommerce-apg-weight-and-postcodestatecountry-shipping` v3.11.0

- Generated: 2026-07-27 02:49:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `768dbd725d3c38f2a9367ccce136b19596693439ec9feaeb8c16b0672c9b1aef`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `includes/admin/funciones.php:305` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/funciones.php
+++ b/includes/admin/funciones.php
@@ -305 +305 @@
+// FIX: json_decode($apg_shipping_settings) OR unserialize($apg_shipping_settings, ['allowed_classes' => false])
 $apg_shipping_settings = is_array( $opcion ) ? $opcion : maybe_unserialize( $opcion );
```

### 🟡 DESERIALIZE — `includes/admin/funciones.php:347` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/funciones.php
+++ b/includes/admin/funciones.php
@@ -347 +347 @@
+// FIX: json_decode($id[ 1 ]) OR unserialize($id[ 1 ], ['allowed_classes' => false])
 return ( isset( $id[ 1 ] ) ) ? maybe_unserialize( get_option( 'woocommerce_apg_shipping_' . $id[ 1 ] . '_settings' ) ) : [];
```

---

```
======================================
Round Summary

Target:          woocommerce-apg-weight-and-postcodestatecountry-shipping
Version:         3.11.0
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $apg_shipping_settings = is_array( $opcion ) ? $opcion : maybe_unserialize( $opc
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

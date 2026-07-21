# Vulnerability Scan Report — `ithemeland-bulk-variation-editing-for-woocommerce` v2.1.0

- Generated: 2026-07-18 02:02:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cc163ad5d4e42774e19e1bb6f39ba0261bb1fc8b03d8d9d4b69a4c6fe1e8f771`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 LFI — `classes/requests/Ajax_Handler.php:1864` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/requests/Ajax_Handler.php
+++ b/classes/requests/Ajax_Handler.php
@@ -1864 +1864 @@
+        // FIX: use an allowlist; validate_file($product_object) and restrict to a known base dir
         $product_object = $this->product_repository->get_product_object_by_ids(['include' => array_map('intval', $_POST['product_ids'])]);
```

---

```
======================================
Round Summary

Target:          ithemeland-bulk-variation-editing-for-woocommerce
Version:         2.1.0
Finding:         lfi via include/require
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $product_object = $this->product_repository->get_product_object_by_ids(['include
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```

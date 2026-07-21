# Vulnerability Scan Report — `ithemeland-woo-bulk-product-editor-lite` v4.1.0

- Generated: 2026-07-18 13:48:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d370fbae517ee5fcc67d03e78cafff8f49d4ff0abdd74b8ace1f2a3c6e70c890`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 LFI — `classes/controllers/WCBEL_Ajax.php:1721` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/controllers/WCBEL_Ajax.php
+++ b/classes/controllers/WCBEL_Ajax.php
@@ -1721 +1721 @@
+        // FIX: use an allowlist; validate_file($product_object) and restrict to a known base dir
         $product_object = $this->product_repository->get_product_object_by_ids(['include' => array_map('intval', $_POST['product_ids'])]);
```

---

```
======================================
Round Summary

Target:          ithemeland-woo-bulk-product-editor-lite
Version:         4.1.0
Finding:         lfi via include/require
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $product_object = $this->product_repository->get_product_object_by_ids(['include
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```

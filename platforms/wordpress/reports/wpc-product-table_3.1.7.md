# Vulnerability Scan Report — `wpc-product-table` v3.1.7

- Generated: 2026-07-18 01:55:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9187d359d60e6ce686963df691be9fc55f5778b966b807c2c045990b18e9197d`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `wpc-product-table.php:1395` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpc-product-table.php
+++ b/wpc-product-table.php
@@ -1395 +1395 @@
+                        // FIX: use an allowlist; validate_file($post_id) and restrict to a known base dir
                         update_post_meta( $post_id, 'include', sanitize_text_field( wp_unslash( $_POST['wpcpt_configuration_include_products'] ) ) );
```

---

```
======================================
Round Summary

Target:          wpc-product-table
Version:         3.1.7
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/failed.json updated
Next Step:       no candidates; move on
======================================
```

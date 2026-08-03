# Vulnerability Scan Report — `stock-sync-for-woocommerce` v2.10.0

- Generated: 2026-08-03 10:42:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5cabc3aade4951a37113f17690a13abfb2a98ebfee7388378f53f844a404be50`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/admin/class-woo-stock-sync-ui.php:166` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-woo-stock-sync-ui.php
+++ b/includes/admin/class-woo-stock-sync-ui.php
@@ -166 +166 @@
+			// FIX: use an allowlist; validate_file($query) and restrict to a known base dir
 			$query->set( 'include', $search_product_ids );
```

---

```
======================================
Round Summary

Target:          stock-sync-for-woocommerce
Version:         2.10.0
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $query->set( 'include', $search_product_ids );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

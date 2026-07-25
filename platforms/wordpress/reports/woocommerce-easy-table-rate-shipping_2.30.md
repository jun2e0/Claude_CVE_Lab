# Vulnerability Scan Report — `woocommerce-easy-table-rate-shipping` v2.30

- Generated: 2026-07-25 13:53:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c141bb528f954371304b0f6e22153055f94919fde7e2000e8e33f1bc339e631a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ SQLI — `woocommerce-table-rate-plugin.php:1808` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/woocommerce-table-rate-plugin.php
+++ b/woocommerce-table-rate-plugin.php
@@ -1808 +1808 @@
+						// FIX: $wpdb->prepare( "... WHERE col = %s", $zone_name )   /* never interpolate raw */
 						$zone_name = $wpdb->get_col( "
```

---

```
======================================
Round Summary

Target:          woocommerce-easy-table-rate-shipping
Version:         2.30
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```

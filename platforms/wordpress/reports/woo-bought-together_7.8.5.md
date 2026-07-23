# Vulnerability Scan Report — `woo-bought-together` v7.8.5

- Generated: 2026-07-23 04:12:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4c6328be0337f6da4c74da183624d912e06021df6bf72a050de049756975e37d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ SQLI — `includes/class-woobt.php:2326` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-woobt.php
+++ b/includes/class-woobt.php
@@ -2326 +2326 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $ids )   /* never interpolate raw */
                 $ids = $wpdb->get_col( $wpdb->prepare( "SELECT post_id FROM $wpdb->postmeta WHERE meta_key='_sku' AND meta_value = %s;", $sku ) );
```

---

```
======================================
Round Summary

Target:          woo-bought-together
Version:         7.8.5
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```

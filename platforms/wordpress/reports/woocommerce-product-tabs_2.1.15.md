# Vulnerability Scan Report — `woocommerce-product-tabs` v2.1.15

- Generated: 2026-07-22 08:18:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `452b9e1709575dbcbb2c731c4b4e7c7a4f89e5befb6a69d979543fc09a047cd2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ XSS — `src/Admin/Single_Tab.php:323` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Single_Tab.php
+++ b/src/Admin/Single_Tab.php
@@ -323 +323 @@
+		// FIX: esc_html( $priority )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input type="number" name="_wpt_option_priority" id="_wpt_option_priority" value="' . $priority . '" min="0" style="max-width:70px;"/>';
```

---

```
======================================
Round Summary

Target:          woocommerce-product-tabs
Version:         2.1.15
Finding:         xss via echo
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo '<input type="number" name="_wpt_option_priority" id="_wpt_option_priority"
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

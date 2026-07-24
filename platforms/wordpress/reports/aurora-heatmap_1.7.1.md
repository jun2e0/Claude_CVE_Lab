# Vulnerability Scan Report — `aurora-heatmap` v1.7.1

- Generated: 2026-07-24 03:19:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `53977729cf429b0e7954d18c425ba07257f5fa3c306911bf2222e843a491b054`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ SQLI — `class-aurora-heatmap-basic.php:1396` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class-aurora-heatmap-basic.php
+++ b/class-aurora-heatmap-basic.php
@@ -1396 +1396 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $row )   /* never interpolate raw */
 		$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}ahm_pages WHERE url = %s", $url ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
```

---

```
======================================
Round Summary

Target:          aurora-heatmap
Version:         1.7.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```

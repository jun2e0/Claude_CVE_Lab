# Vulnerability Scan Report — `say-what` v2.2.6

- Generated: 2026-07-27 09:40:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2e204f8e347fd4a2d5d747831348b251eacfa09a12ef1005eb4113245ed2d2f0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 SQLI — `src/ListTable.php:78` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/src/ListTable.php
+++ b/src/ListTable.php
@@ -78 +78 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 $this->items = $wpdb->get_results( $sql, ARRAY_A );
```

---

```
======================================
Round Summary

Target:          say-what
Version:         2.2.6
Finding:         sqli via wpdb->get_results
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $this->items = $wpdb->get_results( $sql, ARRAY_A );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

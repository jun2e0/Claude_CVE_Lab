# Vulnerability Scan Report — `gallery-videos` v2.5.1

- Generated: 2026-08-03 03:28:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f13ba10afa78cb23d90fc5c66b3cd7d81030e8a85cbe05ec4ccabe8acbc039b4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `admin/class-tsvg-list.php:32` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-tsvg-list.php
+++ b/admin/class-tsvg-list.php
@@ -32 +32 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->get_results( $sql, "ARRAY_A");
```

---

```
======================================
Round Summary

Target:          gallery-videos
Version:         2.5.1
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $result = $wpdb->get_results( $sql, "ARRAY_A");
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

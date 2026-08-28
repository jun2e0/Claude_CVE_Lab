# Vulnerability Scan Report — `um-terms-conditions` v2.2.0

- Generated: 2026-08-28 13:03:27Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `81d33565f47e9c0197d15b9bfa34b71bdee264dabb152bdc2873ee0038f8142f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `includes/admin/class-dashboard.php:178` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-dashboard.php
+++ b/includes/admin/class-dashboard.php
@@ -178 +178 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 $count = $wpdb->query(
```

---

```
======================================
Round Summary

Target:          um-terms-conditions
Version:         2.2.0
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $count = $wpdb->query(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

# Vulnerability Scan Report — `eri-file-library` v1.1.5

- Generated: 2026-07-30 01:37:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dc29cc85cd381a5c93e57a1ba94054e3eca0044b2cf904c9f0e6d4345cd1583c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `inc/report.php:427` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/report.php
+++ b/inc/report.php
@@ -427 +427 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $downloads )   /* never interpolate raw */
 $downloads = $wpdb->get_results( "
```

---

```
======================================
Round Summary

Target:          eri-file-library
Version:         1.1.5
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $downloads = $wpdb->get_results( "
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

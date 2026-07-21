# Vulnerability Scan Report — `database-collation-fix` v1.2.11

- Generated: 2026-07-17 08:30:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `db2834a4a6cdd7d21102dabc67974824d2cc0af5fa250f4187e4cba22af29ca0`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `databasecollationfix.php:154` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/databasecollationfix.php
+++ b/databasecollationfix.php
@@ -154 +154 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 $res = $wpdb->query($sql);  // phpcs:ignore
```

---

```
======================================
Round Summary

Target:          database-collation-fix
Version:         1.2.11
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $res = $wpdb->query($sql);  // phpcs:ignore
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```

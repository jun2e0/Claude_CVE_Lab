# Vulnerability Scan Report — `daext-autolinks-manager` v1.10.11

- Generated: 2026-07-28 05:16:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6be18278d352a5b68c98d06891d7847ea71ee76f519c84144ec3052d3c4e41ea`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `inc/class-daextam-rest.php:186` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class-daextam-rest.php
+++ b/inc/class-daextam-rest.php
@@ -186 +186 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $requests )   /* never interpolate raw */
 $requests = $wpdb->get_results(
```

---

```
======================================
Round Summary

Target:          daext-autolinks-manager
Version:         1.10.11
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $requests = $wpdb->get_results(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

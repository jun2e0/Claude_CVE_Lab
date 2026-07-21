# Vulnerability Scan Report — `daext-interlinks-manager` v1.18

- Generated: 2026-07-20 16:46:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d4017ab9db4c502b04629cf28236f45064e96ab781d691086e69c49b9ab22ded`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `inc/class-daextinma-rest.php:389` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class-daextinma-rest.php
+++ b/inc/class-daextinma-rest.php
@@ -389 +389 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $requests )   /* never interpolate raw */
 $requests = $wpdb->get_results(
```

### 🟡 SQLI — `inc/class-daextinma-rest.php:520` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class-daextinma-rest.php
+++ b/inc/class-daextinma-rest.php
@@ -520 +520 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $requests )   /* never interpolate raw */
 $requests = $wpdb->get_results(
```

---

```
======================================
Round Summary

Target:          daext-interlinks-manager
Version:         1.18
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $requests = $wpdb->get_results(
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```

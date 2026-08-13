# Vulnerability Scan Report — `manage-user-columns` v1.0.7

- Generated: 2026-08-13 01:03:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e058473b9133fbec07a0435468441ce44ddab83dbc9e54273d5b3c9900fcaf9c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `ajax-functions.php:18` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ajax-functions.php
+++ b/ajax-functions.php
@@ -18 +18 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $_meta )   /* never interpolate raw */
 $_meta = $wpdb->get_results("SELECT DISTINCT meta_key FROM ".$wpdb->base_prefix."usermeta WHERE meta_key LIKE '%".$q."%' ORDER BY CHAR_LENGTH(meta_key) LIMIT 10", ARRAY_A);
```

### 🔶 SQL_INJECTION — `ajax-functions.php:18` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $_meta reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          manage-user-columns
Version:         1.0.7
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $_meta = $wpdb->get_results("SELECT DISTINCT meta_key FROM ".$wpdb->base_prefix.
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

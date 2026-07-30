# Vulnerability Scan Report — `passwords-manager` v0.0

- Generated: 2026-07-30 00:42:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8e081f3dd8559c2086e7755e15218e8287018eb00493a7ad65174e210126fc8e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |

## Findings (candidates / confirmed)

### 🟡 LFI — `include/admin-page/addon/csv-export/index.php:142` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/admin-page/addon/csv-export/index.php
+++ b/include/admin-page/addon/csv-export/index.php
@@ -142 +142 @@
+// FIX: use an allowlist; validate_file($filename) and restrict to a known base dir
 @readfile($filename);
```

### 🟡 SQLI — `include/pms-categories-ajax-action.php:68` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/pms-categories-ajax-action.php
+++ b/include/pms-categories-ajax-action.php
@@ -68 +68 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $trs3 )   /* never interpolate raw */
 $trs3 = $wpdb->get_results($query3);
```

---

```
======================================
Round Summary

Target:          passwords-manager
Version:         0.0
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      @readfile($filename);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

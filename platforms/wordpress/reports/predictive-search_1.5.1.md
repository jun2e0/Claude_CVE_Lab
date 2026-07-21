# Vulnerability Scan Report — `predictive-search` v1.5.1

- Generated: 2026-07-17 17:39:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3a67bcb4c528fb9a8f37890684a7084cab75ee781324ddc9434bf9ee366ab924`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `admin/settings/global-settings.php:272` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/settings/global-settings.php
+++ b/admin/settings/global-settings.php
@@ -272 +272 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results("SELECT post_id, post_title FROM ".$wpdb->prefix."ps_posts WHERE post_id IN (" . implode(',', $items_excluded ) . ") ORDER BY post_title ASC");
```

### 🟡 SQLI — `admin/settings/global-settings.php:314` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/settings/global-settings.php
+++ b/admin/settings/global-settings.php
@@ -314 +314 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results("SELECT term_id, name FROM ".$wpdb->prefix."ps_taxonomy WHERE term_id IN (" . implode(',', $items_excluded ) . ") ORDER BY name ASC");
```

---

```
======================================
Round Summary

Target:          predictive-search
Version:         1.5.1
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $results = $wpdb->get_results("SELECT post_id, post_title FROM ".$wpdb->prefix."
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```

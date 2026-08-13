# Vulnerability Scan Report — `email-before-download` v6.9.8

- Generated: 2026-08-13 04:39:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8941dcd3852837852a66a1f42f91ed1c1346acee2310d9d75dbfa2304302ef75`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `admin/class-email-before-download-table.php:70` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-email-before-download-table.php
+++ b/admin/class-email-before-download-table.php
@@ -70 +70 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $totalitems )   /* never interpolate raw */
 $totalitems = $this->db->query($query);
```

### 🟡 SQLI — `admin/class-email-before-download-table.php:92` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-email-before-download-table.php
+++ b/admin/class-email-before-download-table.php
@@ -92 +92 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 $this->items = $this->db->get_results($query);
```

---

```
======================================
Round Summary

Target:          email-before-download
Version:         6.9.8
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $totalitems = $this->db->query($query);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

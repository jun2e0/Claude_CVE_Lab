# Vulnerability Scan Report — `simple-membership-wp-user-import` v1.9.2

- Generated: 2026-10-06 06:25:39Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1118d9771359ca2baf1e8dfc3053b4b633c27e30232eceaf2ff25cd6c3c5f397`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `classes/class.swpm_wp_user_list.php:92` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class.swpm_wp_user_list.php
+++ b/classes/class.swpm_wp_user_list.php
@@ -92 +92 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $totalitems )   /* never interpolate raw */
 $totalitems = $wpdb->query($query); //return the total number of affected rows
```

### 🟡 SQLI — `classes/class.swpm_wp_user_list.php:114` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class.swpm_wp_user_list.php
+++ b/classes/class.swpm_wp_user_list.php
@@ -114 +114 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 $this->items = $wpdb->get_results($query, ARRAY_A);
```

### 🔶 SQL_INJECTION — `classes/class.swpm_wp_user_list.php:92` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $totalitems reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `classes/class.swpm_wp_user_list.php:114` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $query reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          simple-membership-wp-user-import
Version:         1.9.2
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $totalitems = $wpdb->query($query); //return the total number of affected rows
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

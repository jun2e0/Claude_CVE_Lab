# Vulnerability Scan Report — `next-active-directory-integration` v3.2.3

- Generated: 2026-08-19 01:53:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `813c73c167f0bfc7d9529778f94d44b59dc0f8451bec0dcc5072f826d8d0e394`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 SQLI — `src/shared/WordPress/Multisite/Ui/Table/ProfileAssignment.php:196` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/src/shared/WordPress/Multisite/Ui/Table/ProfileAssignment.php
+++ b/src/shared/WordPress/Multisite/Ui/Table/ProfileAssignment.php
@@ -196 +196 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total )   /* never interpolate raw */
 $total = $wpdb->get_var(str_replace('SELECT *', 'SELECT COUNT( blog_id )', $query));
```

### 🟢 SQLI — `src/shared/WordPress/Multisite/Ui/Table/ProfileAssignment.php:200` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/src/shared/WordPress/Multisite/Ui/Table/ProfileAssignment.php
+++ b/src/shared/WordPress/Multisite/Ui/Table/ProfileAssignment.php
@@ -200 +200 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 $this->items = $wpdb->get_results($query, ARRAY_A);
```

### 🔶 SQL_INJECTION — `src/shared/WordPress/Multisite/Ui/Table/ProfileAssignment.php:196` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $total reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `src/shared/WordPress/Multisite/Ui/Table/ProfileAssignment.php:200` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $query reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `functions.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -19 +19 @@
+			// FIX: use an allowlist; validate_file($params) and restrict to a known base dir
 			$params = json_decode(file_get_contents('php://input'), true);
```

---

```
======================================
Round Summary

Target:          next-active-directory-integration
Version:         3.2.3
Finding:         sqli via wpdb->get_var
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      $total = $wpdb->get_var(str_replace('SELECT *', 'SELECT COUNT( blog_id )', $quer
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

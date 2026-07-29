# Vulnerability Scan Report — `advanced-database-cleaner` v4.2.0

- Generated: 2026-07-29 00:05:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ff741b52cf64a380046e57a9742c397e85d7e162944026879d8610137666c866`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 4 |

## Findings (candidates / confirmed)

### 🟢 SQLI — `includes/models/class-adbc-tables.php:913` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $table_name)]: taint reaches wpdb->get_col

**Suggested fix (diff):**

```diff
--- a/includes/models/class-adbc-tables.php
+++ b/includes/models/class-adbc-tables.php
@@ -913 +913 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_col( "SHOW COLUMNS FROM `{$table_name}`", 0 );
```

### 🟢 SQLI — `includes/models/class-adbc-tables.php:985` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $table_name)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/models/class-adbc-tables.php
+++ b/includes/models/class-adbc-tables.php
@@ -985 +985 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $columns )   /* never interpolate raw */
 $columns = $wpdb->get_results( "SHOW FULL COLUMNS FROM `{$table_name}`", ARRAY_A );
```

### 🟢 SQLI — `includes/models/class-adbc-tables.php:1000` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $table_name)]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/includes/models/class-adbc-tables.php
+++ b/includes/models/class-adbc-tables.php
@@ -1000 +1000 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $create_row )   /* never interpolate raw */
 $create_row = $wpdb->get_row( "SHOW CREATE TABLE `{$table_name}`", ARRAY_A );
```

### 🟢 RCE — `includes/utils/validator/class-adbc-automation-validator.php:42` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $task_details)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/utils/validator/class-adbc-automation-validator.php
+++ b/includes/utils/validator/class-adbc-automation-validator.php
@@ -42 +42 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $key ) + allowlist
 if ( ! array_key_exists( $key, $task_details ) || ! call_user_func( [ self::class, $validation_method ], $task_details[ $key ] ) ) {
```

---

```
======================================
Round Summary

Target:          advanced-database-cleaner
Version:         4.2.0
Finding:         sqli via wpdb->get_col
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $results = $wpdb->get_col( "SHOW COLUMNS FROM `{$table_name}`", 0 );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

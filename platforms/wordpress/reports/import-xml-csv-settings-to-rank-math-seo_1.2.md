# Vulnerability Scan Report — `import-xml-csv-settings-to-rank-math-seo` v1.2

- Generated: 2026-07-20 16:41:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4be87daf4e49b4dc5c05a6f11fdb111143c50548029d515f6ef3c7f901ca6bf7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `classes/class-helpers.php:51` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class-helpers.php
+++ b/classes/class-helpers.php
@@ -51 +51 @@
+// FIX: json_decode($import_options_arr) OR unserialize($import_options_arr, ['allowed_classes' => false])
 $import_options_arr = unserialize($import_options['options']);
```

### 🟡 DESERIALIZE — `classes/class-helpers.php:108` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class-helpers.php
+++ b/classes/class-helpers.php
@@ -108 +108 @@
+// FIX: json_decode($import_options_arr) OR unserialize($import_options_arr, ['allowed_classes' => false])
 $import_options_arr = unserialize($import_options['options']);
```

## Cross-verified false positives

### ⚫ SQLI — `classes/class-helpers.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-helpers.php
+++ b/classes/class-helpers.php
@@ -47 +47 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $import_options )   /* never interpolate raw */
             $import_options = $wpdb->get_row( $wpdb->prepare("SELECT options FROM $imports_table WHERE id = %d", $import_id), ARRAY_A );
```

### ⚫ SQLI — `classes/class-helpers.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-helpers.php
+++ b/classes/class-helpers.php
@@ -104 +104 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $import_options )   /* never interpolate raw */
             $import_options = $wpdb->get_row( $wpdb->prepare("SELECT options FROM $imports_table WHERE id = %d", $import_id), ARRAY_A );
```

---

```
======================================
Round Summary

Target:          import-xml-csv-settings-to-rank-math-seo
Version:         1.2
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      $import_options_arr = unserialize($import_options['options']);
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```

# Vulnerability Scan Report — `listify-xml-csv-listings-import` v1.1.2

- Generated: 2026-07-18 07:15:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0caf034bcbf21e6529c865af4d9b6c1643145736c0d9132a04b5fbfda3b0c038`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `classes/class-helper.php:57` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class-helper.php
+++ b/classes/class-helper.php
@@ -57 +57 @@
+// FIX: json_decode($import_options_arr) OR unserialize($import_options_arr, ['allowed_classes' => false])
 $import_options_arr = unserialize($import_options['options']);
```

### 🟡 DESERIALIZE — `classes/class-helper.php:62` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/class-helper.php
+++ b/classes/class-helper.php
@@ -62 +62 @@
+// FIX: json_decode($import_options_arr) OR unserialize($import_options_arr, ['allowed_classes' => false])
 $import_options_arr = empty($import_options) ? array() : unserialize($import_options['option_value']);
```

## Cross-verified false positives

### ⚫ SQLI — `classes/class-helper.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-helper.php
+++ b/classes/class-helper.php
@@ -53 +53 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $import_options )   /* never interpolate raw */
             $import_options = $wpdb->get_row( $wpdb->prepare("SELECT options FROM $imports_table WHERE id = %d", $import_id), ARRAY_A );
```

### ⚫ SQLI — `classes/class-helper.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-helper.php
+++ b/classes/class-helper.php
@@ -61 +61 @@
-                $import_options = $wpdb->get_row( $wpdb->prepare("SELECT option_name, option_value FROM $wpdb->options WHERE option_name = %s", '_wpallimport_session_' . $import_id . '_'), ARRAY_A );				
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $import_options )   /* never interpolate raw */
+                $import_options = $wpdb->get_row( $wpdb->prepare("SELECT option_name, option_value FROM $wpdb->options WHERE option_name = %s", '_wpallimport_session_' . $import_id . '_'), ARRAY_A );
```

---

```
======================================
Round Summary

Target:          listify-xml-csv-listings-import
Version:         1.1.2
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      $import_options_arr = unserialize($import_options['options']);
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```

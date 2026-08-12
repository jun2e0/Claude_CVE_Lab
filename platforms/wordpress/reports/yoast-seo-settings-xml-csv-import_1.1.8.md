# Vulnerability Scan Report — `yoast-seo-settings-xml-csv-import` v1.1.8

- Generated: 2026-08-12 05:24:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d409792b9a36389941b10729841212ba4d1fe126f8ce1d64ef434bc88b840d3f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| ⚫ likely_false_positive | 2 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `yoast-addon.php:440` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/yoast-addon.php
+++ b/yoast-addon.php
@@ -440 +440 @@
+// FIX: json_decode($import_options_arr) OR unserialize($import_options_arr, ['allowed_classes' => false])
 $import_options_arr = unserialize($import_options['options']);
```

### 🟡 DESERIALIZE — `yoast-addon.php:445` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/yoast-addon.php
+++ b/yoast-addon.php
@@ -445 +445 @@
+// FIX: json_decode($import_options_arr) OR unserialize($import_options_arr, ['allowed_classes' => false])
 $import_options_arr = empty($import_options) ? array() : unserialize($import_options['option_value']);
```

## Cross-verified false positives

### ⚫ SQLI — `yoast-addon.php:436` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/yoast-addon.php
+++ b/yoast-addon.php
@@ -436 +436 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $import_options )   /* never interpolate raw */
 	$import_options = $wpdb->get_row( $wpdb->prepare("SELECT options FROM $imports_table WHERE id = %d", $import_id), ARRAY_A );
```

### ⚫ SQLI — `yoast-addon.php:444` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/yoast-addon.php
+++ b/yoast-addon.php
@@ -444 +444 @@
-		$import_options = $wpdb->get_row( $wpdb->prepare("SELECT option_name, option_value FROM $wpdb->options WHERE option_name = %s", '_wpallimport_session_' . $import_id . '_'), ARRAY_A );				
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $import_options )   /* never interpolate raw */
+		$import_options = $wpdb->get_row( $wpdb->prepare("SELECT option_name, option_value FROM $wpdb->options WHERE option_name = %s", '_wpallimport_session_' . $import_id . '_'), ARRAY_A );
```

---

```
======================================
Round Summary

Target:          yoast-seo-settings-xml-csv-import
Version:         1.1.8
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      $import_options_arr = unserialize($import_options['options']);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

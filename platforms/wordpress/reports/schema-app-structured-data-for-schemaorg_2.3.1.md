# Vulnerability Scan Report — `schema-app-structured-data-for-schemaorg` v2.3.1

- Generated: 2026-08-06 06:10:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `78b3e6cf27f22b37a2610bb39d8436b40693e6258fef03b90b95cbdbc58a666d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `lib/SchemaEditor.php:160` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/lib/SchemaEditor.php
+++ b/lib/SchemaEditor.php
@@ -160 +160 @@
+// FIX: esc_html( $MarkupCustom )   /* or esc_attr / wp_kses_post depending on context */
 <a class="Edit dashicons dashicons-edit" style="<?php print $MarkupCustom ? 'display: none;' : ''; ?> position: absolute; bottom: 10px; right: 32px;" href="#"></a>
```

### 🟢 XSS — `lib/SchemaEditor.php:168` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/lib/SchemaEditor.php
+++ b/lib/SchemaEditor.php
@@ -168 +168 @@
+// FIX: esc_html( $MarkupCustom )   /* or esc_attr / wp_kses_post depending on context */
 <span class="custom" style="<?php print $MarkupCustom ? '' : 'display: none;'; ?>">This is custom markup.</span>
```

## Cross-verified false positives

### ⚫ XSS — `lib/SchemaSettings.php:781` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/SchemaSettings.php
+++ b/lib/SchemaSettings.php
@@ -781 +781 @@
+					// FIX: esc_html( $_POST['debug_delete_transient'] )   /* or esc_attr / wp_kses_post depending on context */
 					printf( '<div class="notice notice-success is-dismissible"> <p>Debugging: Schema cache deleted with Id: %s</p> </div>', sanitize_key( $_POST['debug_delete_transient'] ) );
```

---

```
======================================
Round Summary

Target:          schema-app-structured-data-for-schemaorg
Version:         2.3.1
Finding:         xss via print
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      <a class="Edit dashicons dashicons-edit" style="<?php print $MarkupCustom ? 'dis
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

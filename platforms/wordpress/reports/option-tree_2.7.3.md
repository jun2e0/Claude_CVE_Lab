# Vulnerability Scan Report — `option-tree` v2.7.3

- Generated: 2026-07-29 14:17:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3780dfa4abb557f9b05e2f7d4a3ca926ef8362671d54e269f0dbc89f6c4e1d83`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `includes/ot-functions-admin.php:3739` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $insertion)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/includes/ot-functions-admin.php
+++ b/includes/ot-functions-admin.php
@@ -3739 +3739 @@
+// FIX: sanitize_file_name( basename( $f ) ) + base-dir containment check
 fwrite( $f, "{$insertion}\n" ); // phpcs:ignore
```

### 🟢 PATH_TRAVERSAL — `includes/ot-functions-admin.php:3750` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $insertion)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/includes/ot-functions-admin.php
+++ b/includes/ot-functions-admin.php
@@ -3750 +3750 @@
+// FIX: sanitize_file_name( basename( $f ) ) + base-dir containment check
 fwrite( $f, "{$insertion}\n" ); // phpcs:ignore
```

### 🟢 DESERIALIZE — `includes/ot-functions-admin.php:5068` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $value)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/ot-functions-admin.php
+++ b/includes/ot-functions-admin.php
@@ -5068 +5068 @@
+// FIX: json_decode($decoded) OR unserialize($decoded, ['allowed_classes' => false])
 $decoded = maybe_unserialize( $decoded );
```

## Cross-verified false positives

### ⚫ XSS — `includes/class-ot-settings.php:354` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-ot-settings.php
+++ b/includes/class-ot-settings.php
@@ -354 +354 @@
+							// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<form method="post" action="' . esc_url_raw( str_replace( '&settings-updated=true', '', $_SERVER['REQUEST_URI'] ) ) . '">'; // phpcs:ignore
```

---

```
======================================
Round Summary

Target:          option-tree
Version:         2.7.3
Finding:         path_traversal via fwrite
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      fwrite( $f, "{$insertion}\n" ); // phpcs:ignore
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

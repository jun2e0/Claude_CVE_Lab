# Vulnerability Scan Report — `gallery-slider-for-woocommerce` v3.2.1

- Generated: 2026-10-15 22:56:07Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cad02bfd4b33fafd0adf3c9cbdb1f34673aeb3ef8b6c08bb9e226bc328c2b3ed`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 4 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 7 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 RCE — `admin/partials/shapedplugin-framework/classes/metabox-options.class.php:496` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/admin/partials/shapedplugin-framework/classes/metabox-options.class.php
+++ b/admin/partials/shapedplugin-framework/classes/metabox-options.class.php
@@ -496 +496 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data[ $field_id ] ) + allowlist
 $data[ $field_id ] = call_user_func( $field['sanitize'], $field_value );
```

### 🟢 RCE — `admin/partials/shapedplugin-framework/classes/metabox-options.class.php:504` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/admin/partials/shapedplugin-framework/classes/metabox-options.class.php
+++ b/admin/partials/shapedplugin-framework/classes/metabox-options.class.php
@@ -504 +504 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $has_validated ) + allowlist
 $has_validated = call_user_func( $field['validate'], $field_value );
```

### 🟢 RCE — `admin/partials/shapedplugin-framework/classes/metabox-options.class.php:531` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/admin/partials/shapedplugin-framework/classes/metabox-options.class.php
+++ b/admin/partials/shapedplugin-framework/classes/metabox-options.class.php
@@ -531 +531 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data[ $field_id ] ) + allowlist
 $data[ $field_id ] = call_user_func( $field['sanitize'], $field_value );
```

### 🟢 RCE — `admin/partials/shapedplugin-framework/classes/metabox-options.class.php:541` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/admin/partials/shapedplugin-framework/classes/metabox-options.class.php
+++ b/admin/partials/shapedplugin-framework/classes/metabox-options.class.php
@@ -541 +541 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $has_validated ) + allowlist
 $has_validated = call_user_func( $field['validate'], $field_value );
```

## Cross-verified false positives

### ⚫ XSS — `includes/class-woo-gallery-slider-import-export.php:129` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-woo-gallery-slider-import-export.php
+++ b/includes/class-woo-gallery-slider-import-export.php
@@ -129 +129 @@
+// FIX: esc_html( $export )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( $export, JSON_PRETTY_PRINT );
```

---

```
======================================
Round Summary

Target:          gallery-slider-for-woocommerce
Version:         3.2.1
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      $data[ $field_id ] = call_user_func( $field['sanitize'], $field_value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

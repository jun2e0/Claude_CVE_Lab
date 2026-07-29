# Vulnerability Scan Report — `advanced-wp-reset` v2.0.7

- Generated: 2026-07-29 06:48:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e1bbb0fe4fff2f2727dd54b840041693bee4e05e5145d2cab7c235aea412575d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/endpoints/snapshot-controller.class.php:301` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches readfile with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/includes/endpoints/snapshot-controller.class.php
+++ b/includes/endpoints/snapshot-controller.class.php
@@ -301 +301 @@
+// FIX: use an allowlist; validate_file($file['path']) and restrict to a known base dir
 readfile($file['path']);
```

### 🟢 HEADER_INJECTION — `includes/endpoints/snapshot-controller.class.php:297` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/endpoints/snapshot-controller.class.php
+++ b/includes/endpoints/snapshot-controller.class.php
@@ -297 +297 @@
+// FIX: strip CR/LF and sanitize before header( $file['path'] )
 header('Content-Disposition: attachment; filename="' . basename($file['path']) . '"');
```

### 🟢 PATH_TRAVERSAL — `includes/endpoints/snapshot-controller.class.php:304` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/endpoints/snapshot-controller.class.php
+++ b/includes/endpoints/snapshot-controller.class.php
@@ -304 +304 @@
+// FIX: sanitize_file_name( basename( $file['path'] ) ) + base-dir containment check
 unlink($file['path']);
```

## Cross-verified false positives

### ⚫ XSS — `advanced-wp-reset.class.php:224` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/advanced-wp-reset.class.php
+++ b/advanced-wp-reset.class.php
@@ -224 +224 @@
+							// FIX: esc_html( $AWR_new_URI )   /* or esc_attr / wp_kses_post depending on context */
 							<a class="awpr-notice-button awpr-notice-button-outline-primary rounded" href="<?php echo esc_url( $AWR_new_URI ); ?>"><?php _e('I Already Did', 'advanced-wp-reset'); ?></a>
```

### ⚫ XSS — `advanced-wp-reset.class.php:225` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/advanced-wp-reset.class.php
+++ b/advanced-wp-reset.class.php
@@ -225 +225 @@
+							// FIX: esc_html( $AWR_new_URI )   /* or esc_attr / wp_kses_post depending on context */
 							<a class="awpr-notice-button-link" href="<?php echo esc_url( $AWR_new_URI ); ?>"><?php _e('Please Don\'t Show This Again', 'advanced-wp-reset'); ?></a>
```

### ⚫ XSS — `advanced-wp-reset.class.php:352` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/advanced-wp-reset.class.php
+++ b/advanced-wp-reset.class.php
@@ -352 +352 @@
+						// FIX: esc_html( $AWR_new_URI )   /* or esc_attr / wp_kses_post depending on context */
 						<a class="awpr-notice-button-link" href="<?php echo esc_url( $AWR_new_URI ); ?>"><?php _e('HIDE', 'advanced-wp-reset'); ?></a>
```

---

```
======================================
Round Summary

Target:          advanced-wp-reset
Version:         2.0.7
Finding:         lfi via readfile
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 3
Root Cause:      readfile($file['path']);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

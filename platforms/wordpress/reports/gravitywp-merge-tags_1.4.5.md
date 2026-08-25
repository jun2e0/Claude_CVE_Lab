# Vulnerability Scan Report — `gravitywp-merge-tags` v1.4.5

- Generated: 2026-08-25 10:21:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `31600e79a22f724bf31295151b0563c68f696c4b9555f33b7a43e6474f594db2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 LFI — `class-gwp-mergetags.php:332` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class-gwp-mergetags.php
+++ b/class-gwp-mergetags.php
@@ -332 +332 @@
+// FIX: use an allowlist; validate_file($template) and restrict to a known base dir
 include $template;
```

## Cross-verified false positives

### ⚫ XSS — `templates/template-gravity-flow.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/template-gravity-flow.php
+++ b/templates/template-gravity-flow.php
@@ -35 +35 @@
+				// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 				<td><a href="<?php echo esc_attr( admin_url() . 'admin.php?page=gf_edit_forms&view=settings&subview=gravityflow&id=' . absint( $_GET['id'] ) . '&fid=' . $step->get_id() ); ?>"><?php echo esc_html( $step->get_name() ); ?></a></td>
```

### ⚫ XSS — `templates/template-gravity-flow.php:89` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/template-gravity-flow.php
+++ b/templates/template-gravity-flow.php
@@ -89 +89 @@
+							// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo esc_html( GFAPI::get_field( absint( $_GET['id'] ), $rule['fieldId'] )->label . ':' . $rule['fieldId'] . '--' . $rule['operator'] . '--' . $condition );
```

### ⚫ XSS — `templates/template-gravity-flow.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/template-gravity-flow.php
+++ b/templates/template-gravity-flow.php
@@ -104 +104 @@
+				// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 				<td>[gravitywp_count formid=<?php echo esc_html( (string) absint( $_GET['id'] ) ); ?> workflow_step=<?php echo esc_html( (string) $step->get_id() ); ?>]</td>
```

---

```
======================================
Round Summary

Target:          gravitywp-merge-tags
Version:         1.4.5
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 3
Root Cause:      include $template;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

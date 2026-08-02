# Vulnerability Scan Report — `sticky-header-oceanwp` v1.0.8

- Generated: 2026-08-02 07:18:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3c4684f8e6e916897fe5ca347ef37aad182e1477e15dc42b364d8e3fc6f8c8dc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `sticky-header-oceanwp.php:81` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/sticky-header-oceanwp.php
+++ b/sticky-header-oceanwp.php
@@ -81 +81 @@
+	        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	        update_option('oceanwp_header_style', esc_sql($_POST['oceanwp_header_style']));
```

### 🟢 XSS — `sticky-header-oceanwp.php:42` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/sticky-header-oceanwp.php
+++ b/sticky-header-oceanwp.php
@@ -42 +42 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<script>var sticky_header_style = "'. get_option('oceanwp_header_style') .'";</script>';
```

### 🟢 XSS — `sticky-header-oceanwp.php:96` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/sticky-header-oceanwp.php
+++ b/sticky-header-oceanwp.php
@@ -96 +96 @@
+// FIX: esc_html( $style )   /* or esc_attr / wp_kses_post depending on context */
 <option<?php echo $style == $current_style ? ' selected' : '' ?>><?php echo $style ?></option>
```

---

```
======================================
Round Summary

Target:          sticky-header-oceanwp
Version:         1.0.8
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      update_option('oceanwp_header_style', esc_sql($_POST['oceanwp_header_style']));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

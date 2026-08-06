# Vulnerability Scan Report — `instant-css` v1.2.2

- Generated: 2026-08-05 23:09:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `41e534f194ccafb11c650ac0f9d1d35a088d362b5aa95da6ad3cb8da3948ba6f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🟢 likely_true_positive_dataflow | 6 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `classes/class.instantcss_ajax.php:59` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/class.instantcss_ajax.php
+++ b/classes/class.instantcss_ajax.php
@@ -59 +59 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('icss_css',  $css, true);
```

### 🟠 OPTIONS_WRITE — `classes/class.instantcss_ajax.php:67` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/class.instantcss_ajax.php
+++ b/classes/class.instantcss_ajax.php
@@ -67 +67 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('icss_postcss',  $postcss, true);
```

### 🟠 OPTIONS_WRITE — `classes/class.instantcss_ajax.php:92` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/class.instantcss_ajax.php
+++ b/classes/class.instantcss_ajax.php
@@ -92 +92 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('icss_theme',  $newTheme, true);
```

### 🟠 OPTIONS_WRITE — `classes/class.instantcss_ajax.php:135` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/class.instantcss_ajax.php
+++ b/classes/class.instantcss_ajax.php
@@ -135 +135 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('icss_preprocessor',  $newPreprocessor, true);
```

### 🟠 OPTIONS_WRITE — `classes/class.instantcss_ajax.php:180` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/class.instantcss_ajax.php
+++ b/classes/class.instantcss_ajax.php
@@ -180 +180 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('icss_minify',  $minifyOption, true);
```

### 🟢 PATH_TRAVERSAL — `classes/class.instantcss.php:130` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [second-order stored->read]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/classes/class.instantcss.php
+++ b/classes/class.instantcss.php
@@ -130 +130 @@
+// FIX: sanitize_file_name( basename( $cssFile ) ) + base-dir containment check
 if (fwrite($cssFile, $styles))
```

### 🟢 XSS — `classes/class.instantcss.php:133` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/class.instantcss.php
+++ b/classes/class.instantcss.php
@@ -133 +133 @@
+// FIX: esc_html( $styles )   /* or esc_attr / wp_kses_post depending on context */
 echo '<style type="text/css" id="instant-css">' . $styles . '</style>';
```

### 🟢 XSS — `classes/class.instantcss_ajax.php:37` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/class.instantcss_ajax.php
+++ b/classes/class.instantcss_ajax.php
@@ -37 +37 @@
+// FIX: esc_html( $styles )   /* or esc_attr / wp_kses_post depending on context */
 echo $styles;
```

### 🟢 XSS — `classes/class.instantcss_ajax.php:113` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/class.instantcss_ajax.php
+++ b/classes/class.instantcss_ajax.php
@@ -113 +113 @@
+// FIX: esc_html( $theme )   /* or esc_attr / wp_kses_post depending on context */
 echo $theme;
```

### 🟢 XSS — `classes/class.instantcss_ajax.php:159` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/class.instantcss_ajax.php
+++ b/classes/class.instantcss_ajax.php
@@ -159 +159 @@
+// FIX: esc_html( $preprocessor )   /* or esc_attr / wp_kses_post depending on context */
 echo $preprocessor;
```

### 🟢 XSS — `classes/class.instantcss_ajax.php:203` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/class.instantcss_ajax.php
+++ b/classes/class.instantcss_ajax.php
@@ -203 +203 @@
+// FIX: esc_html( $minify )   /* or esc_attr / wp_kses_post depending on context */
 echo $minify;
```

---

```
======================================
Round Summary

Target:          instant-css
Version:         1.2.2
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 0
Root Cause:      update_option('icss_css',  $css, true);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

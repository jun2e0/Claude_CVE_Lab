# Vulnerability Scan Report — `gravity-forms-pdf-extended` v6.12.6.3

- Generated: 2026-07-23 13:37:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `628813cf9b57a85b12a8d9084b0873d5dbcebd7469893649c3710015c5a44b5a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `src/Controller/Controller_Custom_Fonts.php:460` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file

**Suggested fix (diff):**

```diff
--- a/src/Controller/Controller_Custom_Fonts.php
+++ b/src/Controller/Controller_Custom_Fonts.php
@@ -460 +460 @@
+			// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 			$file = new $this->file( $id, $storage );
```

### 🟠 XSS — `src/View/View_PDF.php:212` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/src/View/View_PDF.php
+++ b/src/View/View_PDF.php
@@ -212 +212 @@
+			// FIX: esc_html( $_GET['print'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( isset( $_GET['print'] ) ) {
```

## Cross-verified false positives

### ⚫ PATH_TRAVERSAL — `src/Controller/Controller_Custom_Fonts.php:500` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/src/Controller/Controller_Custom_Fonts.php
+++ b/src/Controller/Controller_Custom_Fonts.php
@@ -500 +500 @@
+// FIX: sanitize_file_name( basename( $this ) ) + base-dir containment check
 ! @unlink( $this->font_dir_path . $file ) /* phpcs:ignore */
```

---

```
======================================
Round Summary

Target:          gravity-forms-pdf-extended
Version:         6.12.6.3
Finding:         lfi via file
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      $file = new $this->file( $id, $storage );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

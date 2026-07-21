# Vulnerability Scan Report — `pixel-gallery` v2.1.13

- Generated: 2026-07-20 15:41:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `60e3949af8dd4269baf3e176e56406ef958cfcb24b39b09722bea5dbdfc8a6cc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 4 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/helper.php:220` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/helper.php
+++ b/includes/helper.php
@@ -220 +220 @@
+// FIX: esc_html( $custom_css )   /* or esc_attr / wp_kses_post depending on context */
 echo $custom_css . "\n";
```

### 🟢 XSS — `includes/helper.php:227` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/helper.php
+++ b/includes/helper.php
@@ -227 +227 @@
+// FIX: esc_html( $custom_js )   /* or esc_attr / wp_kses_post depending on context */
 echo $custom_js . "\n";
```

### 🟢 XSS — `includes/helper.php:248` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/helper.php
+++ b/includes/helper.php
@@ -248 +248 @@
+// FIX: esc_html( $custom_css_2 )   /* or esc_attr / wp_kses_post depending on context */
 echo $custom_css_2 . "\n";
```

### 🟢 XSS — `includes/helper.php:255` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/helper.php
+++ b/includes/helper.php
@@ -255 +255 @@
+// FIX: esc_html( $custom_js_2 )   /* or esc_attr / wp_kses_post depending on context */
 echo $custom_js_2 . "\n";
```

---

```
======================================
Round Summary

Target:          pixel-gallery
Version:         2.1.13
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      echo $custom_css . "\n";
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```

# Vulnerability Scan Report — `ultimate-post-kit` v4.1.17

- Generated: 2026-07-24 00:18:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f918b27f17c47ab62d34dc6b0b5891acf6c73dc934ea41089e4af28d288b5202`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 4 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/helper.php:958` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/helper.php
+++ b/includes/helper.php
@@ -958 +958 @@
+// FIX: esc_html( $custom_css )   /* or esc_attr / wp_kses_post depending on context */
 echo $custom_css . "\n";
```

### 🟢 XSS — `includes/helper.php:965` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/helper.php
+++ b/includes/helper.php
@@ -965 +965 @@
+// FIX: esc_html( $custom_js )   /* or esc_attr / wp_kses_post depending on context */
 echo $custom_js . "\n";
```

### 🟢 XSS — `includes/helper.php:986` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/helper.php
+++ b/includes/helper.php
@@ -986 +986 @@
+// FIX: esc_html( $custom_css_2 )   /* or esc_attr / wp_kses_post depending on context */
 echo $custom_css_2 . "\n";
```

### 🟢 XSS — `includes/helper.php:993` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/helper.php
+++ b/includes/helper.php
@@ -993 +993 @@
+// FIX: esc_html( $custom_js_2 )   /* or esc_attr / wp_kses_post depending on context */
 echo $custom_js_2 . "\n";
```

---

```
======================================
Round Summary

Target:          ultimate-post-kit
Version:         4.1.17
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      echo $custom_css . "\n";
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

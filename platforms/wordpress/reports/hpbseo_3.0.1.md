# Vulnerability Scan Report — `hpbseo` v3.0.1

- Generated: 2026-08-11 01:29:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7c96d40a5cdd659954f880152114377c5b7aa0080c0b3698c2ce549ba0c751a6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `hpbseo.php:886` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/hpbseo.php
+++ b/hpbseo.php
@@ -886 +886 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 print($html);
```

### 🟡 XSS — `postajax.php:115` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/postajax.php
+++ b/postajax.php
@@ -115 +115 @@
+// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 echo file_get_contents($url, false, stream_context_create($context));
```

### 🟡 LFI — `postajax.php:115` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/postajax.php
+++ b/postajax.php
@@ -115 +115 @@
+// FIX: use an allowlist; validate_file($url) and restrict to a known base dir
 echo file_get_contents($url, false, stream_context_create($context));
```

### 🟢 XSS — `hpbseo.php:788` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/hpbseo.php
+++ b/hpbseo.php
@@ -788 +788 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 print($html);
```

---

```
======================================
Round Summary

Target:          hpbseo
Version:         3.0.1
Finding:         xss via print
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      print($html);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

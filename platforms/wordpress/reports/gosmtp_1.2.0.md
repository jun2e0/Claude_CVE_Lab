# Vulnerability Scan Report — `gosmtp` v1.2.0

- Generated: 2026-07-23 01:35:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6a418f33badd6e589caa7eabfb0a00ab4d8d2c45aadd1d0d11f9b45eb41a84c7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `main/settings.php:149` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/main/settings.php
+++ b/main/settings.php
@@ -149 +149 @@
+// FIX: esc_html( $uri )   /* or esc_attr / wp_kses_post depending on context */
 echo '<script>window.location.href="'.$uri.'";</script>';
```

### 🟢 XSS — `main/settings.php:226` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/main/settings.php
+++ b/main/settings.php
@@ -226 +226 @@
+// FIX: esc_html( $uri )   /* or esc_attr / wp_kses_post depending on context */
 echo '<script>window.location.href="'.$uri.'";</script>';
```

---

```
======================================
Round Summary

Target:          gosmtp
Version:         1.2.0
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo '<script>window.location.href="'.$uri.'";</script>';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

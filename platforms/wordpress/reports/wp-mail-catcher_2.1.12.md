# Vulnerability Scan Report — `wp-mail-catcher` v2.1.12

- Generated: 2026-07-28 01:55:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0de68ccd51742045fbce164df04b63e42006dcfdce4e3d2c0691c8f6aac75979`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 LFI — `src/Bootstrap.php:231` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/src/Bootstrap.php
+++ b/src/Bootstrap.php
@@ -231 +231 @@
+// FIX: use an allowlist; validate_file($view) and restrict to a known base dir
 require $view;
```

## Cross-verified false positives

### ⚫ XSS — `src/Views/Log.php:132` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Views/Log.php
+++ b/src/Views/Log.php
@@ -132 +132 @@
+                       // FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
                        value="<?php echo esc_attr($value); ?>" />
```

---

```
======================================
Round Summary

Target:          wp-mail-catcher
Version:         2.1.12
Finding:         lfi via include/require
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      require $view;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

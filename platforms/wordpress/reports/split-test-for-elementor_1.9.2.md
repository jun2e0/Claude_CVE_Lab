# Vulnerability Scan Report — `split-test-for-elementor` v1.9.2

- Generated: 2026-07-26 03:06:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7404ef80810b488ec23ea36283c49f75f4d44a9a061356a2f5b1297e92d5a465`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 OPEN_REDIRECT — `Classes/Events/SendHeadersEvent.php:215` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/Classes/Events/SendHeadersEvent.php
+++ b/Classes/Events/SendHeadersEvent.php
@@ -215 +215 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $dest, home_url() ) )
 wp_redirect($dest, 302);
```

### 🟢 OPEN_REDIRECT — `Classes/Events/SendHeadersEvent.php:224` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/Classes/Events/SendHeadersEvent.php
+++ b/Classes/Events/SendHeadersEvent.php
@@ -224 +224 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $dest, home_url() ) )
 wp_redirect($dest, 302);
```

## Cross-verified false positives

### ⚫ XSS — `Admin/views/statistics/index.view.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Admin/views/statistics/index.view.php
+++ b/Admin/views/statistics/index.view.php
@@ -83 +83 @@
+		// FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
 		<form action="<?php echo esc_url($_SERVER["REQUEST_URI"]); ?>" method="post">
```

---

```
======================================
Round Summary

Target:          split-test-for-elementor
Version:         1.9.2
Finding:         open_redirect via wp_redirect
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      wp_redirect($dest, 302);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

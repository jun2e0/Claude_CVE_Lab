# Vulnerability Scan Report — `angie` v1.1.11

- Generated: 2026-07-24 13:35:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8029379653c3fc941de9872f4bba154e2d7b71a2c926c0a2ca49cfef30999387`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |

## Findings (candidates / confirmed)

### 🟢 RCE — `modules/super-admin/classes/php-executor.php:49` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `eval`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $code)]: taint reaches eval

**Suggested fix (diff):**

```diff
--- a/modules/super-admin/classes/php-executor.php
+++ b/modules/super-admin/classes/php-executor.php
@@ -49 +49 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $return_value ) + allowlist
 $return_value = eval( $code ); // @codingStandardsIgnoreLine
```

### 🟢 XSS — `modules/super-admin/classes/php-executor.php:63` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $code)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/modules/super-admin/classes/php-executor.php
+++ b/modules/super-admin/classes/php-executor.php
@@ -63 +63 @@
+// FIX: esc_html( $return_value )   /* or esc_attr / wp_kses_post depending on context */
 $return_value = print_r( $return_value, true );
```

### 🟢 LFI — `modules/super-admin/classes/rest-api-controller.php:216` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/modules/super-admin/classes/rest-api-controller.php
+++ b/modules/super-admin/classes/rest-api-controller.php
@@ -216 +216 @@
+// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 $content = file_get_contents( $resolved ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

---

```
======================================
Round Summary

Target:          angie
Version:         1.1.11
Finding:         rce via eval
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $return_value = eval( $code ); // @codingStandardsIgnoreLine
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

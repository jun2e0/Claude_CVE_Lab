# Vulnerability Scan Report — `miniorange-oauth-20-server` v6.2.1

- Generated: 2026-07-25 12:29:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9c2704b6a1383a17e87e95b463816432f6d687eb03569b1e9b44f8c08b7a7015`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `errorlogs/class-mo-oauth-server-debug.php:38` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $message)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/errorlogs/class-mo-oauth-server-debug.php
+++ b/errorlogs/class-mo-oauth-server-debug.php
@@ -38 +38 @@
+// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 $message       = '[ ' . $time . ' UTC]: ' . print_r( $message, true ) . PHP_EOL; //phpcs:ignore -- This is in debug logs.
```

---

```
======================================
Round Summary

Target:          miniorange-oauth-20-server
Version:         6.2.1
Finding:         xss via print_r
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $message       = '[ ' . $time . ' UTC]: ' . print_r( $message, true ) . PHP_EOL;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

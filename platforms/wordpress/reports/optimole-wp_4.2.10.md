# Vulnerability Scan Report — `optimole-wp` v4.2.10

- Generated: 2026-07-24 15:56:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `073dfade8e8f586680b1199a64d84157e2fbd6aa770fb8175a89528f8919a31f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `inc/rest.php:1042` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/inc/rest.php
+++ b/inc/rest.php
@@ -1042 +1042 @@
+			// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 			do_action( 'optml_log', 'Storing profile data: ' . $url . ' - ' . $device_type . ' - ' . print_r( $above_fold_images, true ) . print_r( $sanitized_selectors, true ) . print_r( $sanitized_lcp_data, true ) . print_r( $sanitized_missing_dimensions, true ) . print_r( $sanitized_missing_srcsets, true ) . print_r( $sanitized_crop_status, true ) );
```

### 🟢 XSS — `inc/logger.php:241` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/logger.php
+++ b/inc/logger.php
@@ -241 +241 @@
+// FIX: esc_html( $logs )   /* or esc_attr / wp_kses_post depending on context */
 echo $logs;
```

---

```
======================================
Round Summary

Target:          optimole-wp
Version:         4.2.10
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      do_action( 'optml_log', 'Storing profile data: ' . $url . ' - ' . $device_type .
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

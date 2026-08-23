# Vulnerability Scan Report — `jagif-woo-free-gift` v2.0.5

- Generated: 2026-08-23 01:43:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `35d3a06b60a9a76f9f5c3a2269fccc8ccd1a1624018158f48fad795e59c4f713`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/functions.php:115` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -115 +115 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'jagif_dropdown_variation_attribute_options_html', $html, wc_clean( $args ) );// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

## Cross-verified false positives

### ⚫ XSS — `frontend/frontend.php:1246` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/frontend.php
+++ b/frontend/frontend.php
@@ -1246 +1246 @@
+                   // FIX: esc_html( $pack_id )   /* or esc_attr / wp_kses_post depending on context */
                    value="<?php echo esc_attr( $pack_id ); ?>">
```

### ⚫ XSS — `frontend/frontend.php:1248` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/frontend.php
+++ b/frontend/frontend.php
@@ -1248 +1248 @@
+                   // FIX: esc_html( $rule_id )   /* or esc_attr / wp_kses_post depending on context */
                    value="<?php echo esc_attr( $rule_id ); ?>">
```

---

```
======================================
Round Summary

Target:          jagif-woo-free-gift
Version:         2.0.5
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      echo apply_filters( 'jagif_dropdown_variation_attribute_options_html', $html, wc
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

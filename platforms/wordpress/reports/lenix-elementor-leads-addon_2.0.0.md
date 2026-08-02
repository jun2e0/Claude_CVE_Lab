# Vulnerability Scan Report — `lenix-elementor-leads-addon` v2.0.0

- Generated: 2026-08-02 05:07:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e426ea24f696f017b5bfb5300fae2181caf4b2988d4f97f4be9a271a8d8a69d5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `inc/class-lenix-custom-fields.php:574` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/inc/class-lenix-custom-fields.php
+++ b/inc/class-lenix-custom-fields.php
@@ -574 +574 @@
+                    // FIX: esc_html( $option )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<option value="' . esc_attr($option) . '" ' . selected($current, $option, false) . '>' . esc_html($option) . '</option>';
```

---

```
======================================
Round Summary

Target:          lenix-elementor-leads-addon
Version:         2.0.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo '<option value="' . esc_attr($option) . '" ' . selected($current, $option, 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

# Vulnerability Scan Report — `custom-css-pro` v1.0.8

- Generated: 2026-07-27 04:39:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ceee0fe6ea41cd615934d7826fa93ece32b34618211f3412805ade572e27fa5b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `index.php:103` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -103 +103 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <div id="ccp-data"><?php echo get_option('ccp-data'); ?></div>
```

### 🟢 XSS — `index.php:225` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -225 +225 @@
+// FIX: esc_html( $custom_css )   /* or esc_attr / wp_kses_post depending on context */
 echo $custom_css;
```

---

```
======================================
Round Summary

Target:          custom-css-pro
Version:         1.0.8
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <div id="ccp-data"><?php echo get_option('ccp-data'); ?></div>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

# Vulnerability Scan Report — `qi-blocks` v1.5.1

- Generated: 2026-07-26 13:22:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9a9971ae6328cbcbdecb4beaabc90c61de6df5e7ba16bc523ee1dd20a1176ca2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `helpers/helper.php:204` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $params)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/helpers/helper.php
+++ b/helpers/helper.php
@@ -204 +204 @@
+// FIX: esc_html( $module )   /* or esc_attr / wp_kses_post depending on context */
 echo qi_blocks_get_template_part( $module, $template, $slug, $params );
```

---

```
======================================
Round Summary

Target:          qi-blocks
Version:         1.5.1
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo qi_blocks_get_template_part( $module, $template, $slug, $params );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

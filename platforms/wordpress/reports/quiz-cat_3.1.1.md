# Vulnerability Scan Report — `quiz-cat` v3.1.1

- Generated: 2026-07-25 01:45:42Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `877003375df67a73bd96610ae72e8db11f2a5d1fecc8b9b47c203b40fbad61e8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/post-type.php:190` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches short_echo

**Suggested fix (diff):**

```diff
--- a/includes/post-type.php
+++ b/includes/post-type.php
@@ -190 +190 @@
+// FIX: esc_html( $modal_style )   /* or esc_attr / wp_kses_post depending on context */
 <div id='fca-quiz-select' class="fca-qc-modal" <?= $modal_style?> >
```

---

```
======================================
Round Summary

Target:          quiz-cat
Version:         3.1.1
Finding:         xss via short_echo
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <div id='fca-quiz-select' class="fca-qc-modal" <?= $modal_style?> >
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

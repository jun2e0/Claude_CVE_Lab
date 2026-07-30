# Vulnerability Scan Report — `tool-tips-for-contact-form-7` v1.0

- Generated: 2026-07-29 23:58:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2add4b63fe84a79f50ab8dc05699c764afd17ccf1e6f8184509135feb7770608`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/admin.php:92` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin.php
+++ b/includes/admin.php
@@ -92 +92 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <input type="radio" name="question_img" value="question_1.png" <?php checked('question_1.png',get_option('question_img')); ?> checked><label for="label-1"><img class="quote_cart" src="<?php echo TTFCF7_PLUGIN_URL ;?>/public/images/question_1.png"></label>
```

### 🟢 XSS — `includes/admin.php:96` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin.php
+++ b/includes/admin.php
@@ -96 +96 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <input type="radio" name="question_img" value="question_5.png" <?php checked('question_5.png',get_option('question_img')); ?>><label for="label-1"><img class="quote_cart" src="<?php echo TTFCF7_PLUGIN_URL ;?>/public/images/question_5.png"></label>
```

---

```
======================================
Round Summary

Target:          tool-tips-for-contact-form-7
Version:         1.0
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <input type="radio" name="question_img" value="question_1.png" <?php checked('qu
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

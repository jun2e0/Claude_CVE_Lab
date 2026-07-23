# Vulnerability Scan Report — `srs-simple-hits-counter` v2.2.3

- Generated: 2026-07-23 13:00:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d2168e899634d2b4e11831355e84239b53e3deff2c02b776aa3cab0518e51188`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ XSS — `SRS_Simple_Hits_Counter.php:461` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/SRS_Simple_Hits_Counter.php
+++ b/SRS_Simple_Hits_Counter.php
@@ -461 +461 @@
+                            // FIX: esc_html( $_GET['range_filter'] )   /* or esc_attr / wp_kses_post depending on context */
                             <option value="month" <?php if(isset($_GET['range_filter']) && sanitize_text_field($_GET['range_filter']) == 'month'){ echo "selected"; } ?>>Month to date</option>
```

### ⚫ XSS — `SRS_Simple_Hits_Counter.php:463` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/SRS_Simple_Hits_Counter.php
+++ b/SRS_Simple_Hits_Counter.php
@@ -463 +463 @@
+                        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="hidden" name="page" value="<?php echo esc_attr($_GET['page']) ?>">
```

---

```
======================================
Round Summary

Target:          srs-simple-hits-counter
Version:         2.2.3
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```

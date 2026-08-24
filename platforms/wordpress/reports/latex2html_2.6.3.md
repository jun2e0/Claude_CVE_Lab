# Vulnerability Scan Report — `latex2html` v2.6.3

- Generated: 2026-08-23 23:10:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4ec5157b81ed565f635cc76861c99fa9dc52f9cdf6de29cd468193fa5316ebf9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `inc/settings_page.php:116` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/settings_page.php
+++ b/inc/settings_page.php
@@ -116 +116 @@
+                      // FIX: esc_html( $_GET['message'] )   /* or esc_attr / wp_kses_post depending on context */
                       echo sprintf("<p>" . esc_html__("Please check your bibtex data, the key %s already exists in the database.", 'latex2html') . "</p>", "<strong>" . esc_html(sanitize_text_field(wp_unslash($_GET['message']))) . "</strong>");
```

---

```
======================================
Round Summary

Target:          latex2html
Version:         2.6.3
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```

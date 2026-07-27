# Vulnerability Scan Report — `envialosimple-email-marketing-y-newsletters-gratis` v2.4.6

- Generated: 2026-07-27 04:35:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0b957062770a00a658d27c72f66ceecf7811d51f632a25fadce5897d982d140c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `pages/contacts/list/html.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pages/contacts/list/html.php
+++ b/pages/contacts/list/html.php
@@ -23 +23 @@
+                    // FIX: esc_html( $_GET['maillist'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" ref="maillist" value="<?php echo sanitize_text_field(esc_attr($_GET['maillist'])); ?>" />
```

---

```
======================================
Round Summary

Target:          envialosimple-email-marketing-y-newsletters-gratis
Version:         2.4.6
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```

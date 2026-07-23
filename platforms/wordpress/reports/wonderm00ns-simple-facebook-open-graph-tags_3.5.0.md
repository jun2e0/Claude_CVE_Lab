# Vulnerability Scan Report — `wonderm00ns-simple-facebook-open-graph-tags` v3.5.0

- Generated: 2026-07-23 09:12:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `48ed3406fd975d9a23b30ccc71209d31c757c2cd3b7bba527d17142970441b08`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `admin/class-webdados-fb-open-graph-admin.php:549` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-webdados-fb-open-graph-admin.php
+++ b/admin/class-webdados-fb-open-graph-admin.php
@@ -549 +549 @@
+											// FIX: esc_html( $_GET['wd_fb_og_error'] )   /* or esc_attr / wp_kses_post depending on context */
 											echo '<br/>' . esc_attr( sanitize_text_field( wp_unslash( $_GET['wd_fb_og_error'] ) ) );
```

---

```
======================================
Round Summary

Target:          wonderm00ns-simple-facebook-open-graph-tags
Version:         3.5.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```

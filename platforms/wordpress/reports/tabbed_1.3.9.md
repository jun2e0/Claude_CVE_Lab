# Vulnerability Scan Report — `tabbed` v1.3.9

- Generated: 2026-08-10 22:33:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `05ef18583283d83bf9762e2f6dc55d10252af62b13c42a573b55ad0cb921d49e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `Tabs.php:105` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Tabs.php
+++ b/Tabs.php
@@ -105 +105 @@
+						// FIX: esc_html( $_GET['rw_tabs_preview'] )   /* or esc_attr / wp_kses_post depending on context */
 						echo do_shortcode('[Rich_Web_Tabs id="'.sanitize_text_field($_GET['rw_tabs_preview']).'"]');
```

---

```
======================================
Round Summary

Target:          tabbed
Version:         1.3.9
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```

# Vulnerability Scan Report — `auction-nudge` v8.3.3

- Generated: 2026-08-06 04:11:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `76d0beeed9fcd82d5b7ff0c227e149d3d0a006ecde8e5d264af60a6d11682ee9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `inc/admin.php:403` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin.php
+++ b/inc/admin.php
@@ -403 +403 @@
+		// FIX: esc_html( $post_data )   /* or esc_attr / wp_kses_post depending on context */
 		echo wp_kses((string) an_create_shortcode_form($post_data), an_allowable_tags());
```

---

```
======================================
Round Summary

Target:          auction-nudge
Version:         8.3.3
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```

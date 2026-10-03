# Vulnerability Scan Report — `complete-image-sitemap` v1.1.1

- Generated: 2026-10-03 08:11:17Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `56d9f7fd5a2c39e711903df6d8da3f2c6b2f3d87d1f3b45926d2e4b4e5db9359`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔶 FILE_UPLOAD — `complete-image-sitemap.php:122` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in remark_image_sitemap_create (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `complete-image-sitemap.php:74` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/complete-image-sitemap.php
+++ b/complete-image-sitemap.php
@@ -74 +74 @@
+		// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<option value="' .esc_html($key) .'"' .$selected .'>' .esc_html($key) .'</option>';
```

---

```
======================================
Round Summary

Target:          complete-image-sitemap
Version:         1.1.1
Finding:         file_upload via NO-EXT-CHECK
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      no whitelist and no blacklist in this function
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

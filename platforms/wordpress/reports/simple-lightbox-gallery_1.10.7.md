# Vulnerability Scan Report — `simple-lightbox-gallery` v1.10.7

- Generated: 2026-07-27 02:00:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3d9aab14b2246a4695fb380054b7c1d8476deef918a2f2ec6cd633c345aee007`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `simple-lightbox-gallery.php:493` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/simple-lightbox-gallery.php
+++ b/simple-lightbox-gallery.php
@@ -493 +493 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		echo esc_html( $this->admin_thumb( $_POST['imageid'] ) );
```

---

```
======================================
Round Summary

Target:          simple-lightbox-gallery
Version:         1.10.7
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```

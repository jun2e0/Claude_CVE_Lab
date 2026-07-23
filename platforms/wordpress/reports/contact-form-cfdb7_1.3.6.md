# Vulnerability Scan Report — `contact-form-cfdb7` v1.3.6

- Generated: 2026-07-23 00:39:58Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `1f04ce909e1ed5b02f5211cbceb2068225e1babc5c75a75af4314dc8992a628c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `inc/admin-subpage.php:472` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin-subpage.php
+++ b/inc/admin-subpage.php
@@ -472 +472 @@
+        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
         echo "<a href='".esc_html($_SERVER['REQUEST_URI'])."&csv=true&nonce=".$nonce."' style='float:right; margin:0;' class='button'>";
```

---

```
======================================
Round Summary

Target:          contact-form-cfdb7
Version:         1.3.6
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```

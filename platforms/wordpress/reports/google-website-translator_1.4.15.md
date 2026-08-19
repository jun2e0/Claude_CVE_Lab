# Vulnerability Scan Report — `google-website-translator` v1.4.15

- Generated: 2026-08-19 13:55:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f6e34c7f0a882f0caabd97d57bb883a4d6a3ecddc59b6605b433085f8b978038`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ XSS — `classes/common.class.php:936` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/common.class.php
+++ b/classes/common.class.php
@@ -936 +936 @@
+		// FIX: esc_html( $class_name )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div class="' . $class_name . '">' . $result . '</div>';
```

---

```
======================================
Round Summary

Target:          google-website-translator
Version:         1.4.15
Finding:         xss via echo
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo '<div class="' . $class_name . '">' . $result . '</div>';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

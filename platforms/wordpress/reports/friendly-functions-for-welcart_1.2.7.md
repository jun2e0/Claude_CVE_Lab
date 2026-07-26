# Vulnerability Scan Report — `friendly-functions-for-welcart` v1.2.7

- Generated: 2026-07-26 13:31:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `005897a71c3a12bbc8d11fd3bdc9950b1dee423d9d24dd294c11833674437f61`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### ⚪ OPEN_REDIRECT — `functions/ffw_functions.php:243` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/ffw_functions.php
+++ b/functions/ffw_functions.php
@@ -243 +243 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 				wp_redirect($url);
```

### ⚪ OPEN_REDIRECT — `functions/ffw_functions.php:255` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/ffw_functions.php
+++ b/functions/ffw_functions.php
@@ -255 +255 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 			wp_redirect($url);
```

---

```
======================================
Round Summary

Target:          friendly-functions-for-welcart
Version:         1.2.7
Finding:         open_redirect via wp_redirect
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_redirect($url);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

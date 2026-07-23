# Vulnerability Scan Report — `wp-youtube-lyte` v1.7.30

- Generated: 2026-07-23 05:16:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5d57017311d4700c097b2143aa8c6888f0cf62c903fed1fa8e1687eb142ce907`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### ⚪ OPEN_REDIRECT — `lyteCache.php:273` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lyteCache.php
+++ b/lyteCache.php
@@ -273 +273 @@
+    // FIX: wp_safe_redirect( wp_validate_redirect( $origThumbURL, home_url() ) )
     header('Location:  '.  $origThumbURL );
```

### ⚪ HEADER_INJECTION — `lyteCache.php:273` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lyteCache.php
+++ b/lyteCache.php
@@ -273 +273 @@
+    // FIX: strip CR/LF and sanitize before header( $origThumbURL )
     header('Location:  '.  $origThumbURL );
```

---

```
======================================
Round Summary

Target:          wp-youtube-lyte
Version:         1.7.30
Finding:         open_redirect via header_location
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      header('Location:  '.  $origThumbURL );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

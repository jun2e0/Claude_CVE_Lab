# Vulnerability Scan Report — `ssl-insecure-content-fixer` v2.7.2

- Generated: 2026-07-17 08:42:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5ccaedcc2950c05cbc9844e28885f71c2af89f78d979e17f297ff3f7c4a3bb6e`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### ⚪ HEADER_INJECTION — `nowp/ajax.php:236` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/nowp/ajax.php
+++ b/nowp/ajax.php
@@ -236 +236 @@
+		// FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_ORIGIN'] )
 		@header('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN']);
```

### ⚪ HEADER_INJECTION — `nowp/ajax.php:253` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/nowp/ajax.php
+++ b/nowp/ajax.php
@@ -253 +253 @@
+		// FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_ORIGIN'] )
 		@header('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN']);
```

---

```
======================================
Round Summary

Target:          ssl-insecure-content-fixer
Version:         2.7.2
Finding:         header_injection via header
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      @header('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN']);
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```

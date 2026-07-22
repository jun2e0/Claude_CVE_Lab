# Vulnerability Scan Report — `wp-multibyte-patch` v2.9.3

- Generated: 2026-07-22 12:00:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9ea03e06afa1b0ee00b01bebdd9aa04200f510750625933b0affcc0b12eed40a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ HEADER_INJECTION — `wplink.php:31` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wplink.php
+++ b/wplink.php
@@ -31 +31 @@
+	// FIX: strip CR/LF and sanitize before header( $etag )
 	header( "Etag: $etag" );
```

---

```
======================================
Round Summary

Target:          wp-multibyte-patch
Version:         2.9.3
Finding:         header_injection via header
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      header( "Etag: $etag" );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

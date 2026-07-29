# Vulnerability Scan Report — `wp-email-template` v2.8.7

- Generated: 2026-07-29 01:29:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `43152ab8096af563d0ed1eb375e9a4342ba9fc57c6e9bc9a25fe8949e778d4d7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ LFI — `includes/mandrill/Mandrill.php:242` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/mandrill/Mandrill.php
+++ b/includes/mandrill/Mandrill.php
@@ -242 +242 @@
+                // FIX: use an allowlist; validate_file($apikey) and restrict to a known base dir
                 $apikey = trim(file_get_contents($path));
```

---

```
======================================
Round Summary

Target:          wp-email-template
Version:         2.8.7
Finding:         lfi via file_get_contents
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $apikey = trim(file_get_contents($path));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

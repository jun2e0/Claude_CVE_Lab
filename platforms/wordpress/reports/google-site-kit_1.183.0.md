# Vulnerability Scan Report — `google-site-kit` v1.183.0

- Generated: 2026-07-17 02:18:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `320cc656402cd44d808db00acd442a3f86112e5d25e21ebab682b9b0106ba5d4`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### ⚪ LFI — `gtg/measurement.php:349` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/gtg/measurement.php
+++ b/gtg/measurement.php
@@ -349 +349 @@
+        // FIX: use an allowlist; validate_file($body) and restrict to a known base dir
         $body = file_get_contents("php://input") ?? '';
```

---

```
======================================
Round Summary

Target:          google-site-kit
Version:         1.183.0
Finding:         lfi via file_get_contents
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $body = file_get_contents("php://input") ?? '';
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```

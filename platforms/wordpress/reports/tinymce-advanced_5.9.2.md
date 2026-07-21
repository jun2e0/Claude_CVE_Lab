# Vulnerability Scan Report — `tinymce-advanced` v5.9.2

- Generated: 2026-07-17 02:35:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ec4c6635dc9d0f9c27d0256d7b83b3655b5904c936748604c698d256fbfd69c7`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### ⚪ LFI — `tinymce-advanced.php:1086` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/tinymce-advanced.php
+++ b/tinymce-advanced.php
@@ -1086 +1086 @@
+		// FIX: use an allowlist; validate_file($settings) and restrict to a known base dir
 		$settings = @file_get_contents( $_FILES['tadv-import']['tmp_name'] );
```

---

```
======================================
Round Summary

Target:          tinymce-advanced
Version:         5.9.2
Finding:         lfi via file_get_contents
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $settings = @file_get_contents( $_FILES['tadv-import']['tmp_name'] );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```

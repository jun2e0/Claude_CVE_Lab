# Vulnerability Scan Report — `beam-me-up-scotty` v1.0.24

- Generated: 2026-07-27 02:03:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7ffcd8317b18d2230a4b002b7b7538a3701864c1fd6b9071ea06ba36405ac652`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ LFI — `library/classes/otb-beam-me-up-scotty.php:343` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/library/classes/otb-beam-me-up-scotty.php
+++ b/library/classes/otb-beam-me-up-scotty.php
@@ -343 +343 @@
+			// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 			include($this->assets_dir .'/template-parts/content-'. $tab .'.php');
```

---

```
======================================
Round Summary

Target:          beam-me-up-scotty
Version:         1.0.24
Finding:         lfi via include/require
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      include($this->assets_dir .'/template-parts/content-'. $tab .'.php');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

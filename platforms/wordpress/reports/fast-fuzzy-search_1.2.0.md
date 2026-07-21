# Vulnerability Scan Report — `fast-fuzzy-search` v1.2.0

- Generated: 2026-07-17 17:22:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fe015ceebc6e214c8807f66ed6070718dcbb289abc997398554f90ddcd419d4b`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `fast-fuzzy-search.php:637` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/fast-fuzzy-search.php
+++ b/fast-fuzzy-search.php
@@ -637 +637 @@
+// FIX: use an allowlist; validate_file($css) and restrict to a known base dir
 $css = file_get_contents($file);
```

---

```
======================================
Round Summary

Target:          fast-fuzzy-search
Version:         1.2.0
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $css = file_get_contents($file);
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```

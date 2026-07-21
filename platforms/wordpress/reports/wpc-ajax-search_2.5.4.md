# Vulnerability Scan Report — `wpc-ajax-search` v2.5.4

- Generated: 2026-07-17 11:39:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4109b45dfe06b202537b61fb9bf8f2e701062330b9c4c9c50fd98f1fad31cbb8`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `wpc-ajax-search.php:979` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wpc-ajax-search.php
+++ b/wpc-ajax-search.php
@@ -979 +979 @@
+// FIX: use an allowlist; validate_file($return) and restrict to a known base dir
 $return = file_get_contents( $cache_file );
```

---

```
======================================
Round Summary

Target:          wpc-ajax-search
Version:         2.5.4
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $return = file_get_contents( $cache_file );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```

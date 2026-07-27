# Vulnerability Scan Report — `urvanov-syntax-highlighter` v2.9.1

- Generated: 2026-07-27 13:20:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `497b2628f6e32d8db332c506424d3b1685018218a6b34bd2e14b28f3fce5dd7b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `util/theme-editor/class-urvanov-syntax-highlighter-theme-editor.php:803` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/util/theme-editor/class-urvanov-syntax-highlighter-theme-editor.php
+++ b/util/theme-editor/class-urvanov-syntax-highlighter-theme-editor.php
@@ -803 +803 @@
+// FIX: use an allowlist; validate_file($save_args) and restrict to a known base dir
 $save_args->css = file_get_contents($oldPath);
```

---

```
======================================
Round Summary

Target:          urvanov-syntax-highlighter
Version:         2.9.1
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $save_args->css = file_get_contents($oldPath);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

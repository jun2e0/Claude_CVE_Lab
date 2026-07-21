# Vulnerability Scan Report — `clickrank-ai` v3.3.5

- Generated: 2026-07-17 16:24:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8ab13ffe654aebce499ecdfe6d31538191d7d5857170ab59832d6ea302b8449b`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `includes/admin/views/view-admin-shell.php:120` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/view-admin-shell.php
+++ b/includes/admin/views/view-admin-shell.php
@@ -120 +120 @@
+// FIX: use an allowlist; validate_file($view_file) and restrict to a known base dir
 include $view_file;
```

---

```
======================================
Round Summary

Target:          clickrank-ai
Version:         3.3.5
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      include $view_file;
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```

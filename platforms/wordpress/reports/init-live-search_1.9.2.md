# Vulnerability Scan Report — `init-live-search` v1.9.2

- Generated: 2026-07-17 17:22:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1fa10f4c4b9cb9e41a54d03f4ca60383fce59957ee855b053af0cc45f1a04e18`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `includes/settings-page.php:76` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/settings-page.php
+++ b/includes/settings-page.php
@@ -76 +76 @@
+// FIX: use an allowlist; validate_file($tab_file) and restrict to a known base dir
 include $tab_file;
```

---

```
======================================
Round Summary

Target:          init-live-search
Version:         1.9.2
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      include $tab_file;
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```

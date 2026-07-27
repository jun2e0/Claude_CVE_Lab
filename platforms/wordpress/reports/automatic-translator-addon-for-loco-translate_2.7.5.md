# Vulnerability Scan Report — `automatic-translator-addon-for-loco-translate` v2.7.5

- Generated: 2026-07-27 04:30:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c9be925081039a48fb9dd085128cadc4749e88ff861905b84b6bd51ea211eabf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `includes/class-atlt-admin-dashboard.php:170` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-atlt-admin-dashboard.php
+++ b/includes/class-atlt-admin-dashboard.php
@@ -170 +170 @@
+// FIX: use an allowlist; validate_file($template_file) and restrict to a known base dir
 require_once $template_file;
```

---

```
======================================
Round Summary

Target:          automatic-translator-addon-for-loco-translate
Version:         2.7.5
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      require_once $template_file;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

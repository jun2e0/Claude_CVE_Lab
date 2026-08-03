# Vulnerability Scan Report — `graphina-elementor-charts-and-graphs` v3.1.12

- Generated: 2026-08-03 06:48:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4cba7e4268e549609661b409cb8f2d7238b65df9381220a321b68e3cdcddc10d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `includes/Admin/Menu/views/html-admin-menu.php:83` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Menu/views/html-admin-menu.php
+++ b/includes/Admin/Menu/views/html-admin-menu.php
@@ -83 +83 @@
+// FIX: use an allowlist; validate_file($tab_file_name) and restrict to a known base dir
 <?php require_once $tab_file_name; ?>
```

---

```
======================================
Round Summary

Target:          graphina-elementor-charts-and-graphs
Version:         3.1.12
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <?php require_once $tab_file_name; ?>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```

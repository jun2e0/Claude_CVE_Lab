# Vulnerability Scan Report — `limit-login-attempts-reloaded` v3.3.4

- Generated: 2026-07-17 02:38:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3434d860c5c5ea3a0d6c569d9c8adc0f4c1fb1e3f8380f7a9da38cf3f9514b63`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `views/options-page.php:231` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/options-page.php
+++ b/views/options-page.php
@@ -231 +231 @@
+// FIX: use an allowlist; validate_file($active_tab) and restrict to a known base dir
 <?php include_once( LLA_PLUGIN_DIR . 'views/tab-' . $active_tab . '.php' ); ?>
```

---

```
======================================
Round Summary

Target:          limit-login-attempts-reloaded
Version:         3.3.4
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      <?php include_once( LLA_PLUGIN_DIR . 'views/tab-' . $active_tab . '.php' ); ?>
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```

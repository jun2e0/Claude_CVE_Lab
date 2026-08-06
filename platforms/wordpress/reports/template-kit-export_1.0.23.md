# Vulnerability Scan Report — `template-kit-export` v1.0.23

- Generated: 2026-08-06 06:11:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fcfd30dc0e75a8ba5d2e5d9a17430b0890b71a3e742881f938591e9d0201d9a7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `admin/partials/template-kit-export-admin-wrapper.php:65` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/partials/template-kit-export-admin-wrapper.php
+++ b/admin/partials/template-kit-export-admin-wrapper.php
@@ -65 +65 @@
+// FIX: use an allowlist; validate_file($current_active_step) and restrict to a known base dir
 require plugin_dir_path( __FILE__ ) . 'template-kit-export-step-' . $current_active_step . '.php';
```

---

```
======================================
Round Summary

Target:          template-kit-export
Version:         1.0.23
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      require plugin_dir_path( __FILE__ ) . 'template-kit-export-step-' . $current_act
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
